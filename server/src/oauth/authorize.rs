//! The part of the flow that happens in the browser of the user: login and consent.

use super::{
    OAuthService, State,
    pages::{self, ConsentPage, LoginPage},
    protocol::{
        Scope, Scopes, ServerAddress, hash_secret, is_code_challenge, is_same_redirect_uri,
    },
    store::{Client, NewGrant},
};
use crate::{
    auth_service::{check_if_token_is_valid, default_hash, get_login_successful_response},
    tcp_backend_handler::TcpBackendHandler,
};
use actix_web::{
    HttpRequest, HttpResponse,
    http::{
        StatusCode,
        header::{self, HeaderValue},
    },
    web,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use lldap_auth::access_control::{CredentialScope, ValidationResults};
use lldap_domain::types::UserId;
use lldap_domain_handlers::handler::{BackendHandler, BindRequest, LoginHandler};
use lldap_domain_model::error::DomainError;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use tracing::{error, info};
use url::{Url, form_urlencoded};

const MAX_FORM_SIZE: usize = 32 * 1024;
const CONSENT_LIFETIME: Duration = Duration::minutes(10);

const UNKNOWN_CLIENT: &str = "The application is not registered here, or its return address differs from the registered one. In the application, remove this connection together with its saved authentication, and connect again.";
const SESSION_ENDED: &str =
    "The page is too old, or your session has ended. Start again from the application.";
const SERVER_ERROR: &str = "The server failed to process the request. Try again later.";

fn internal_error(e: impl std::fmt::Display) -> HttpResponse {
    error!("OAuth authorization failed: {e}");
    pages::error(StatusCode::INTERNAL_SERVER_ERROR, SERVER_ERROR)
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    response_type: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    resource: Option<String>,
    /// A space-separated list.
    prompt: Option<String>,
}

impl AuthorizeQuery {
    fn has_prompt(&self, value: &str) -> bool {
        self.prompt
            .as_deref()
            .is_some_and(|prompt| prompt.split_ascii_whitespace().any(|p| p == value))
    }
}

/// An authorization request that was found valid, waiting for the answer of the user. It travels
/// through the form with a signature, bound to the session that saw the consent page. That also
/// protects the form from other sites, which can neither read nor make such a value.
#[derive(Serialize, Deserialize)]
struct PendingRequest {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    state: Option<String>,
    user: UserId,
    session: String,
    expiry: DateTime<Utc>,
}

impl PendingRequest {
    fn mac(key: &Hmac<Sha512>, payload: &str) -> Hmac<Sha512> {
        let mut mac = key.clone();
        mac.update(b"lldap-oauth-consent\0");
        mac.update(payload.as_bytes());
        mac
    }

    fn sign(&self, key: &Hmac<Sha512>) -> String {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::json!(self).to_string());
        let signature = URL_SAFE_NO_PAD.encode(Self::mac(key, &payload).finalize().into_bytes());
        format!("{payload}.{signature}")
    }

    fn verify(value: &str, key: &Hmac<Sha512>) -> Option<Self> {
        let (payload, signature) = value.split_once('.')?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        Self::mac(key, payload).verify_slice(&signature).ok()?;
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
    }
}

struct Session {
    token: String,
    credentials: ValidationResults,
}

async fn get_session<Backend>(
    state: &State<Backend>,
    request: &HttpRequest,
) -> Result<Option<Session>, HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let Some(cookie) = request.cookie("token").filter(|c| !c.value().is_empty()) else {
        return Ok(None);
    };
    match check_if_token_is_valid(state, cookie.value()).await {
        // A password reset only allows to set the password.
        Ok(credentials) if credentials.scope == CredentialScope::Full => Ok(Some(Session {
            token: cookie.value().to_owned(),
            credentials,
        })),
        Err(e) if e.as_response_error().status_code().is_server_error() => Err(internal_error(e)),
        _ => Ok(None),
    }
}

fn redirect(location: &str) -> HttpResponse {
    match HeaderValue::from_str(location) {
        Ok(location) => HttpResponse::SeeOther()
            .insert_header((header::LOCATION, location))
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .insert_header((header::REFERRER_POLICY, "no-referrer"))
            .finish(),
        Err(_) => pages::error(StatusCode::BAD_REQUEST, "Invalid request."),
    }
}

/// Only for a `redirect_uri` that the client has registered.
fn redirect_to_client(
    address: &ServerAddress,
    redirect_uri: &str,
    result: (&str, &str),
    state: Option<&str>,
) -> HttpResponse {
    let mut url = match Url::parse(redirect_uri) {
        Ok(url) => url,
        Err(e) => return internal_error(e),
    };
    {
        let mut query = url.query_pairs_mut();
        query.append_pair(result.0, result.1);
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", &address.issuer());
    }
    redirect(url.as_str())
}

fn parse_query(query: &str) -> Option<AuthorizeQuery> {
    web::Query::<AuthorizeQuery>::from_query(query)
        .ok()
        .map(web::Query::into_inner)
}

/// Adds or removes the parameter that asks to log in again.
fn with_login_prompt(query: &str, prompt: bool) -> String {
    let mut result = form_urlencoded::Serializer::new(String::new());
    result.extend_pairs(form_urlencoded::parse(query.as_bytes()).filter(|(k, _)| k != "prompt"));
    if prompt {
        result.append_pair("prompt", "login");
    }
    result.finish()
}

fn authorize_url(address: &ServerAddress, query: &str) -> String {
    format!("{}/oauth/authorize?{query}", address.base_path())
}

/// Finds the client of a request. Without a trusted address to return to, an error must not leave
/// this site.
async fn find_trusted_client(
    service: &OAuthService,
    query: &AuthorizeQuery,
) -> Result<Client, HttpResponse> {
    match service.store.find_client(&query.client_id).await {
        Err(e) => Err(internal_error(e)),
        Ok(Some(client))
            if client
                .redirect_uris
                .iter()
                .any(|registered| is_same_redirect_uri(registered, &query.redirect_uri)) =>
        {
            Ok(client)
        }
        Ok(client) => {
            info!(
                reason = if client.is_some() {
                    "redirect_uri is not registered for this client"
                } else {
                    "unknown client_id"
                },
                "OAuth authorization request rejected"
            );
            Err(pages::error(StatusCode::BAD_REQUEST, UNKNOWN_CLIENT))
        }
    }
}

/// Returns the scopes and the code challenge, or the OAuth error code.
fn check_query(
    address: &ServerAddress,
    query: &AuthorizeQuery,
) -> Result<(Scopes, String), &'static str> {
    if query.response_type.as_deref() != Some("code") {
        return Err("unsupported_response_type");
    }
    let code_challenge = query
        .code_challenge
        .as_ref()
        .filter(|challenge| is_code_challenge(challenge))
        .filter(|_| query.code_challenge_method.as_deref() == Some("S256"))
        .ok_or("invalid_request")?;
    if let Some(resource) = query.resource.as_deref()
        && !resource.is_empty()
        && !address.is_resource(resource)
    {
        return Err("invalid_target");
    }
    let scopes = match query.scope.as_deref().map(str::trim) {
        None | Some("") => Scopes::default(),
        Some(scope) => Scopes::parse(scope).ok_or("invalid_scope")?,
    };
    // The client asks for an answer without any page, but the user always has to consent.
    if query.has_prompt("none") {
        return Err("interaction_required");
    }
    Ok((scopes, code_challenge.clone()))
}

async fn get_authorize<Backend>(
    state: State<Backend>,
    service: web::Data<OAuthService>,
    request: HttpRequest,
) -> Result<HttpResponse, HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let address = &service.address;
    let Some(query) = parse_query(request.query_string()) else {
        return Err(pages::error(
            StatusCode::BAD_REQUEST,
            "The application sent an invalid request.",
        ));
    };
    let client = find_trusted_client(&service, &query).await?;
    let (scopes, code_challenge) = check_query(address, &query).map_err(|error| {
        info!(client_id = %client.id, error, "OAuth authorization request rejected");
        redirect_to_client(
            address,
            &query.redirect_uri,
            ("error", error),
            query.state.as_deref(),
        )
    })?;
    let session = if query.has_prompt("login") {
        None
    } else {
        get_session(&state, &request).await?
    };
    let Some(Session { token, credentials }) = session else {
        let comes_from_other_site = request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|site| site == "cross-site");
        if comes_from_other_site {
            return Ok(pages::reopen(&authorize_url(
                address,
                request.query_string(),
            )));
        }
        return Ok(LoginPage {
            action: &format!("{}/oauth/login", address.base_path()),
            client_name: &client.name,
            request: &with_login_prompt(request.query_string(), false),
            username: "",
            failed: false,
        }
        .render());
    };
    let redirect_host = Url::parse(&query.redirect_uri)
        .map(|url| url[url::Position::BeforeHost..url::Position::AfterPort].to_owned())
        .map_err(internal_error)?;
    let pending = PendingRequest {
        client_id: client.id,
        redirect_uri: query.redirect_uri,
        code_challenge,
        scope: scopes.to_string(),
        state: query.state,
        user: credentials.user.clone(),
        session: hash_secret(&token),
        expiry: Utc::now() + CONSENT_LIFETIME,
    };
    Ok(ConsentPage {
        action: &format!("{}/oauth/authorize", address.base_path()),
        client_name: &client.name,
        redirect_host: &redirect_host,
        user: credentials.user.as_str(),
        reads_whole_directory: credentials.can_read_all(),
        asks_to_write: scopes.contains(Scope::Write),
        is_admin: credentials.is_admin(),
        switch_user_url: &authorize_url(address, &with_login_prompt(request.query_string(), true)),
        request: &pending.sign(&state.jwt_key),
    }
    .render())
}

async fn get_authorize_handler<Backend>(
    state: State<Backend>,
    service: web::Data<OAuthService>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_authorize(state, service, request)
        .await
        .unwrap_or_else(|response| response)
}

#[derive(Deserialize)]
struct ConsentForm {
    request: String,
    decision: String,
    /// The box that allows changes, sent only when it is checked.
    write: Option<String>,
}

async fn post_authorize<Backend>(
    state: State<Backend>,
    service: web::Data<OAuthService>,
    request: HttpRequest,
    form: web::Form<ConsentForm>,
) -> Result<HttpResponse, HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let session_ended = |reason| {
        info!(reason, "OAuth consent rejected");
        pages::error(StatusCode::BAD_REQUEST, SESSION_ENDED)
    };
    let session = get_session(&state, &request)
        .await?
        .ok_or_else(|| session_ended("no valid session"))?;
    let pending = PendingRequest::verify(&form.request, &state.jwt_key)
        .ok_or_else(|| session_ended("invalid form"))?;
    if pending.expiry <= Utc::now() {
        return Err(session_ended("expired form"));
    }
    if pending.session != hash_secret(&session.token) || pending.user != session.credentials.user {
        return Err(session_ended("the form belongs to another session"));
    }
    if form.decision != "approve" {
        return Ok(redirect_to_client(
            &service.address,
            &pending.redirect_uri,
            ("error", "access_denied"),
            pending.state.as_deref(),
        ));
    }
    let scopes = Scopes::parse(&pending.scope).ok_or_else(|| session_ended("unknown scope"))?;
    let scopes = if form.write.is_some() {
        scopes.with_read()
    } else {
        scopes.without_write()
    };
    let grant = NewGrant {
        client_id: pending.client_id,
        user_id: pending.user,
        scopes,
        resource: service.address.resource(),
        redirect_uri: pending.redirect_uri.clone(),
        code_challenge: pending.code_challenge,
    };
    let code = service
        .store
        .create_grant(grant, default_hash(session.token.as_str()))
        .await
        .map_err(internal_error)?
        .ok_or_else(|| session_ended("the session or the client is gone"))?;
    Ok(redirect_to_client(
        &service.address,
        &pending.redirect_uri,
        ("code", &code),
        pending.state.as_deref(),
    ))
}

async fn post_authorize_handler<Backend>(
    state: State<Backend>,
    service: web::Data<OAuthService>,
    request: HttpRequest,
    form: web::Form<ConsentForm>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    post_authorize(state, service, request, form)
        .await
        .unwrap_or_else(|response| response)
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    request: String,
}

/// Another site could otherwise log the user in as someone else, with credentials of its own.
fn is_same_origin(address: &ServerAddress, request: &HttpRequest) -> bool {
    let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok());
    match header("origin") {
        Some(origin) => origin == address.origin(),
        None => header("sec-fetch-site") == Some("same-origin"),
    }
}

async fn post_login<Backend>(
    state: State<Backend>,
    service: web::Data<OAuthService>,
    request: HttpRequest,
    form: web::Form<LoginForm>,
) -> Result<HttpResponse, HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + LoginHandler + 'static,
{
    let LoginForm {
        username,
        password,
        request: query_string,
    } = form.into_inner();
    let address = &service.address;
    if !is_same_origin(address, &request) {
        info!(
            expected_origin = address.origin(),
            "OAuth login rejected: the form was not sent from the address in http_url"
        );
        return Err(pages::error(
            StatusCode::FORBIDDEN,
            "The form was sent from another address. Check that http_url in the configuration of LLDAP is the address you see in the browser.",
        ));
    }
    let query = parse_query(&query_string)
        .ok_or_else(|| pages::error(StatusCode::BAD_REQUEST, SESSION_ENDED))?;
    let client = find_trusted_client(&service, &query).await?;
    let user_id = UserId::new(&username);
    let bind = state
        .get_login_handler()
        .bind(BindRequest {
            name: user_id.clone(),
            password,
        })
        .await;
    match bind {
        Ok(()) => (),
        Err(
            DomainError::AuthenticationError(_)
            | DomainError::AuthenticationProtocolError(_)
            | DomainError::EntityNotFound(_),
        ) => {
            return Ok(LoginPage {
                action: &format!("{}/oauth/login", address.base_path()),
                client_name: &client.name,
                request: &query_string,
                username: &username,
                failed: true,
            }
            .render());
        }
        Err(e) => return Err(internal_error(e)),
    }
    let login = get_login_successful_response(&state, &user_id)
        .await
        .map_err(internal_error)?;
    let mut response = redirect(&authorize_url(
        address,
        &with_login_prompt(&query_string, false),
    ));
    for cookie in login.cookies() {
        response.add_cookie(&cookie).map_err(internal_error)?;
    }
    Ok(response)
}

async fn post_login_handler<Backend>(
    state: State<Backend>,
    service: web::Data<OAuthService>,
    request: HttpRequest,
    form: web::Form<LoginForm>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + LoginHandler + 'static,
{
    post_login(state, service, request, form)
        .await
        .unwrap_or_else(|response| response)
}

pub fn configure<Backend>(cfg: &mut web::ServiceConfig)
where
    Backend: TcpBackendHandler + BackendHandler + LoginHandler + 'static,
{
    let form_config = || {
        web::FormConfig::default()
            .limit(MAX_FORM_SIZE)
            .error_handler(|_, _| {
                actix_web::error::InternalError::from_response(
                    "invalid form",
                    pages::error(StatusCode::BAD_REQUEST, SESSION_ENDED),
                )
                .into()
            })
    };
    cfg.service(
        web::resource("/authorize")
            .app_data(form_config())
            .route(web::get().to(get_authorize_handler::<Backend>))
            .route(web::post().to(post_authorize_handler::<Backend>)),
    )
    .service(
        web::resource("/login")
            .app_data(form_config())
            .route(web::post().to(post_login_handler::<Backend>)),
    );
}
