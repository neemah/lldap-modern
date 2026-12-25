//! The endpoints that clients call directly. They take no cookies.

use super::{
    OAuthService,
    protocol::{Scope, Scopes, ServerAddress, is_allowed_redirect_uri},
    rate_limit::LimitError,
    store::{ACCESS_TOKEN_LIFETIME, Issued},
};
use actix_web::{
    HttpRequest, HttpResponse, HttpResponseBuilder,
    http::{StatusCode, header},
    web,
};
use lldap_domain_model::error::DomainError;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{error, info, warn};

const MAX_BODY_SIZE: usize = 16 * 1024;
const MAX_REDIRECT_URIS: usize = 5;
const MAX_CLIENT_NAME_LENGTH: usize = 100;
const DEFAULT_CLIENT_NAME: &str = "MCP client";

fn respond(status: StatusCode, body: Value) -> HttpResponse {
    HttpResponseBuilder::new(status)
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .json(body)
}

/// `reason` goes to the log, where it may say more than the client should know.
fn reject(
    endpoint: &str,
    status: StatusCode,
    code: &str,
    description: &str,
    reason: &str,
) -> HttpResponse {
    info!(endpoint, error = code, reason, "OAuth request rejected");
    respond(
        status,
        json!({ "error": code, "error_description": description }),
    )
}

fn internal_error(endpoint: &str, e: DomainError) -> HttpResponse {
    error!(endpoint, "OAuth request failed: {e}");
    respond(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({ "error": "server_error" }),
    )
}

async fn server_metadata(service: web::Data<OAuthService>, request: HttpRequest) -> HttpResponse {
    let path = request.match_info().get("path").unwrap_or_default();
    if !path.is_empty() && path != service.address.base_path().trim_start_matches('/') {
        return HttpResponse::NotFound().finish();
    }
    let issuer = service.address.issuer();
    let scopes: Vec<_> = Scope::ALL.iter().map(|s| s.as_str()).collect();
    HttpResponse::Ok().json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": scopes,
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn resource_metadata(service: web::Data<OAuthService>, request: HttpRequest) -> HttpResponse {
    let path = request.match_info().get("path").unwrap_or_default();
    let full_path = format!("{}/mcp", service.address.base_path());
    if !["", "mcp", full_path.trim_start_matches('/')].contains(&path) {
        return HttpResponse::NotFound().finish();
    }
    let scopes: Vec<_> = Scope::ALL.iter().map(|s| s.as_str()).collect();
    HttpResponse::Ok().json(json!({
        "resource": service.address.resource(),
        "authorization_servers": [service.address.issuer()],
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
        "resource_name": "LLDAP",
    }))
}

#[derive(Deserialize)]
struct RegistrationRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
}

/// The name is shown to the user and written to the log: no control or invisible characters, such
/// as the ones that change the direction of the text around them.
fn clean_client_name(name: Option<String>) -> String {
    let name: String = name
        .unwrap_or_default()
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .take(MAX_CLIENT_NAME_LENGTH)
        .collect();
    let name = name.trim();
    if name.is_empty() {
        DEFAULT_CLIENT_NAME.to_owned()
    } else {
        name.to_owned()
    }
}

async fn register(
    service: web::Data<OAuthService>,
    http_request: HttpRequest,
    request: web::Json<RegistrationRequest>,
) -> HttpResponse {
    const ENDPOINT: &str = "register";
    let RegistrationRequest {
        redirect_uris,
        client_name,
    } = request.into_inner();
    if redirect_uris.is_empty()
        || redirect_uris.len() > MAX_REDIRECT_URIS
        || !redirect_uris.iter().all(|uri| is_allowed_redirect_uri(uri))
    {
        return reject(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must have 1 to 5 addresses, each one https, or http on a loopback address",
            "redirect_uris not allowed",
        );
    }
    match service.limiter.check(&http_request) {
        Ok(()) => (),
        Err(LimitError::TooManyRequests) => {
            return reject(
                ENDPOINT,
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "Too many client registrations, try again in an hour",
                "over the limit of client_registrations_per_hour",
            );
        }
        Err(LimitError::Unavailable) => {
            return reject(
                ENDPOINT,
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "Registration is temporarily unavailable",
                "cannot count the registrations",
            );
        }
    }
    match service
        .store
        .register_client(clean_client_name(client_name), redirect_uris)
        .await
    {
        Err(e) => internal_error(ENDPOINT, e),
        Ok(client) => {
            info!(client_id = %client.id, client_name = ?client.name, "OAuth client registered");
            respond(
                StatusCode::CREATED,
                json!({
                    "client_id": client.id,
                    "client_id_issued_at": client.creation_date.and_utc().timestamp(),
                    "client_name": client.name,
                    "redirect_uris": client.redirect_uris,
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                    "scope": Scopes::all().to_string(),
                }),
            )
        }
    }
}

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: Option<String>,
    client_id: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
}

enum TokenError {
    Rejected(StatusCode, &'static str, &'static str),
    Internal(DomainError),
}

impl From<DomainError> for TokenError {
    fn from(e: DomainError) -> Self {
        Self::Internal(e)
    }
}

async fn issue_tokens(
    service: &OAuthService,
    request: TokenRequest,
) -> std::result::Result<Issued, TokenError> {
    let invalid_request =
        |description| TokenError::Rejected(StatusCode::BAD_REQUEST, "invalid_request", description);
    if let Some(resource) = &request.resource
        && !is_resource(&service.address, resource)
    {
        return Err(TokenError::Rejected(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "Tokens are only issued for the MCP server",
        ));
    }
    let client_id = request
        .client_id
        .ok_or_else(|| invalid_request("client_id is required"))?;
    if service.store.find_client(&client_id).await?.is_none() {
        return Err(TokenError::Rejected(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Unknown client, register it again",
        ));
    }
    match request.grant_type.as_deref() {
        Some("authorization_code") => {
            let (Some(code), Some(redirect_uri), Some(code_verifier)) =
                (request.code, request.redirect_uri, request.code_verifier)
            else {
                return Err(invalid_request(
                    "code, redirect_uri and code_verifier are required",
                ));
            };
            Ok(service
                .store
                .exchange_code(&code, &client_id, &redirect_uri, &code_verifier)
                .await?)
        }
        Some("refresh_token") => {
            let refresh_token = request
                .refresh_token
                .ok_or_else(|| invalid_request("refresh_token is required"))?;
            let scopes = request
                .scope
                .as_deref()
                .filter(|scope| !scope.trim().is_empty())
                .map(|scope| {
                    Scopes::parse(scope).ok_or(TokenError::Rejected(
                        StatusCode::BAD_REQUEST,
                        "invalid_scope",
                        "Unknown scope",
                    ))
                })
                .transpose()?;
            Ok(service
                .store
                .refresh(&refresh_token, &client_id, scopes.as_ref())
                .await?)
        }
        Some(_) => Err(TokenError::Rejected(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Only authorization_code and refresh_token are supported",
        )),
        None => Err(invalid_request("grant_type is required")),
    }
}

fn is_resource(address: &ServerAddress, resource: &str) -> bool {
    resource.is_empty() || address.is_resource(resource)
}

async fn token(service: web::Data<OAuthService>, request: web::Form<TokenRequest>) -> HttpResponse {
    const ENDPOINT: &str = "token";
    match issue_tokens(&service, request.into_inner()).await {
        Ok(Ok(pair)) => respond(
            StatusCode::OK,
            json!({
                "access_token": pair.access_token,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_LIFETIME.num_seconds(),
                "refresh_token": pair.refresh_token,
                "scope": pair.scope,
            }),
        ),
        Ok(Err(reason)) => reject(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "The code or the token is invalid, expired or revoked",
            reason,
        ),
        Err(TokenError::Rejected(status, code, description)) => {
            reject(ENDPOINT, status, code, description, description)
        }
        Err(TokenError::Internal(e)) => internal_error(ENDPOINT, e),
    }
}

#[derive(Deserialize)]
struct RevocationRequest {
    token: Option<String>,
    client_id: Option<String>,
}

/// RFC 7009: the answer is the same whether or not the token was known.
async fn revoke(
    service: web::Data<OAuthService>,
    request: web::Form<RevocationRequest>,
) -> HttpResponse {
    const ENDPOINT: &str = "revoke";
    let Some(token) = &request.token else {
        return reject(
            ENDPOINT,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token is required",
            "no token",
        );
    };
    match service
        .store
        .revoke_token(token, request.client_id.as_deref())
        .await
    {
        Ok(()) => respond(StatusCode::OK, json!({})),
        Err(e) => internal_error(ENDPOINT, e),
    }
}

/// The error itself can quote the body, so only its kind goes to the log.
fn invalid_body(kind: &'static str) -> actix_web::Error {
    warn!("OAuth request rejected: the body is not valid {kind}");
    actix_web::error::InternalError::from_response(
        "invalid OAuth request body",
        respond(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_request",
                "error_description": format!("The body must be valid {kind} of at most 16 KB, with each parameter given once"),
            }),
        ),
    )
    .into()
}

pub fn configure_server_metadata(cfg: &mut web::ServiceConfig) {
    for path in ["", "/{path:.*}"] {
        cfg.service(
            web::resource(path)
                .route(web::get().to(server_metadata))
                .route(web::method(actix_web::http::Method::OPTIONS).to(HttpResponse::NoContent)),
        );
    }
}

pub fn configure_resource_metadata(cfg: &mut web::ServiceConfig) {
    for path in ["", "/{path:.*}"] {
        cfg.service(
            web::resource(path)
                .route(web::get().to(resource_metadata))
                .route(web::method(actix_web::http::Method::OPTIONS).to(HttpResponse::NoContent)),
        );
    }
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    let options = || web::method(actix_web::http::Method::OPTIONS).to(HttpResponse::NoContent);
    cfg.app_data(
        web::JsonConfig::default()
            .limit(MAX_BODY_SIZE)
            .content_type_required(false)
            .error_handler(|_, _| invalid_body("JSON")),
    )
    .app_data(
        web::FormConfig::default()
            .limit(MAX_BODY_SIZE)
            .error_handler(|_, _| invalid_body("form data")),
    )
    .service(
        web::resource("/register")
            .route(web::post().to(register))
            .route(options()),
    )
    .service(
        web::resource("/token")
            .route(web::post().to(token))
            .route(options()),
    )
    .service(
        web::resource("/revoke")
            .route(web::post().to(revoke))
            .route(options()),
    );
}
