//! The flow through HTTP, with the routes of the real server.
//!
//! They use SQLite in memory. With LLDAP_TEST_DATABASE_URL set to the address of a PostgreSQL or
//! MySQL server (with a slash at the end), each test makes a database there instead.

use super::{OAuthService, protocol::hash_secret, store};
use crate::{configuration::Configuration, tcp_server::http_config};
use actix_web::{
    App,
    cookie::Cookie,
    http::{
        StatusCode,
        header::{self, HeaderMap},
    },
    test::{self, TestRequest},
    web,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use lldap_auth::access_control::{CredentialScope, Permission, ValidationResults};
use lldap_domain::{requests::CreateUserRequest, types::UserId};
use lldap_domain_handlers::handler::{
    GroupBackendHandler, GroupListerBackendHandler, GroupRequestFilter, UserBackendHandler,
};
use lldap_domain_model::model::{self, OauthClientsColumn, OauthGrantsColumn, OauthTokensColumn};
use lldap_sql_backend_handler::{
    SqlBackendHandler, register_password, sql_tables, test_utils::get_in_memory_db,
};
use pretty_assertions::assert_eq;
use sea_orm::{
    ColumnTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection, EntityTrait,
    PaginatorTrait, QueryFilter, sea_query::Expr,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};
use url::Url;

pub const REDIRECT_URI: &str = "http://localhost:33418/callback";
const VERIFIER: &str = "a-code-verifier-that-is-long-enough-for-the-specification";
const PASSWORD: &str = "correct horse";
const READ_AND_WRITE: &str = "lldap:read lldap:write";

pub struct Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
    cookies: Vec<Cookie<'static>>,
}

impl Response {
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .unwrap_or_else(|| panic!("no {name} in {} {}", self.status, self.body))
            .to_str()
            .unwrap()
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {} {}", self.status, self.body))
    }

    fn location(&self) -> Url {
        assert_eq!(self.status, StatusCode::SEE_OTHER, "{}", self.body);
        Url::parse(self.header("location")).unwrap()
    }

    fn location_parameter(&self, name: &str) -> Option<String> {
        self.location()
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }

    /// The value of the hidden field of a page.
    fn request_field(&self) -> String {
        let (_, rest) = self
            .body
            .split_once("name=\"request\" value=\"")
            .unwrap_or_else(|| panic!("no form in {} {}", self.status, self.body));
        rest.split_once('"').unwrap().0.replace("&amp;", "&")
    }
}

pub struct TestServer {
    pub handler: SqlBackendHandler,
    pub pool: DatabaseConnection,
    config: Configuration,
    service: Option<OAuthService>,
    jwt_blacklist: Arc<RwLock<HashSet<u64>>>,
}

pub struct Tokens {
    pub access: String,
    pub refresh: String,
}

async fn get_database() -> DatabaseConnection {
    let Ok(server) = std::env::var("LLDAP_TEST_DATABASE_URL") else {
        return get_in_memory_db().await;
    };
    let name = format!("lldap_{}", uuid::Uuid::new_v4().simple());
    let admin = Database::connect(format!(
        "{server}{}",
        if server.starts_with("postgres") {
            "postgres"
        } else {
            ""
        }
    ))
    .await
    .unwrap();
    admin
        .execute_unprepared(&format!("CREATE DATABASE {name}"))
        .await
        .unwrap();
    admin.close().await.unwrap();
    let mut options = ConnectOptions::new(format!("{server}{name}"));
    options.max_connections(5);
    Database::connect(options).await.unwrap()
}

impl TestServer {
    pub async fn new() -> Self {
        Self::with_config(|_| ()).await
    }

    pub async fn with_config(change: impl FnOnce(&mut Configuration)) -> Self {
        let pool = get_database().await;
        sql_tables::init_table(&pool).await.unwrap();
        crate::jwt_sql_tables::init_table(&pool).await.unwrap();
        // Building a configuration writes a key file, unless there is a seed.
        let mut config = crate::configuration::ConfigurationBuilder::default()
            .key_seed(Some("seed".into()))
            .build()
            .unwrap();
        config.http_url.0 = Url::parse("http://localhost:17170").unwrap();
        config.mcp_options.enabled = true;
        change(&mut config);
        let handler = SqlBackendHandler::new(config.get_server_setup().clone(), pool.clone());
        Self {
            handler,
            service: OAuthService::from_config(&config, pool.clone()).unwrap(),
            pool,
            config,
            jwt_blacklist: Default::default(),
        }
    }

    pub async fn call(&self, request: TestRequest) -> Response {
        let app = test::init_service(App::new().configure(|cfg| {
            http_config(
                cfg,
                self.handler.clone(),
                "jwt secret".into(),
                self.jwt_blacklist.clone(),
                self.config.http_url.0.clone(),
                // With an index, so that a request that falls through to the web interface shows.
                concat!(env!("CARGO_MANIFEST_DIR"), "/../app").into(),
                Default::default(),
            );
            crate::mcp::configure::<SqlBackendHandler>(cfg, self.service.is_some());
            super::configure::<SqlBackendHandler>(cfg, self.service.clone());
        }))
        .await;
        let request = request
            .peer_addr("192.0.2.1:1234".parse().unwrap())
            .to_request();
        let response = match test::try_call_service(&app, request).await {
            Ok(response) => response.map_into_boxed_body(),
            Err(e) => panic!("{e}"),
        };
        let cookies = response
            .response()
            .cookies()
            .map(|cookie| cookie.into_owned())
            .collect();
        Response {
            status: response.status(),
            headers: response.headers().clone(),
            cookies,
            body: String::from_utf8(test::read_body(response).await.to_vec()).unwrap(),
        }
    }

    pub async fn add_user(&self, name: &str, group: Option<&str>) {
        self.handler
            .create_user(CreateUserRequest {
                user_id: UserId::new(name),
                email: format!("{name}@example.com").into(),
                display_name: Some(format!("The {name}")),
                ..Default::default()
            })
            .await
            .unwrap();
        self.set_password(name, PASSWORD).await;
        if let Some(group) = group {
            let group = self.group_id(group).await;
            self.handler
                .add_user_to_group(&UserId::new(name), group)
                .await
                .unwrap();
        }
    }

    pub async fn group_id(&self, name: &str) -> lldap_domain::types::GroupId {
        let filter = GroupRequestFilter::DisplayName(name.into());
        match self
            .handler
            .list_groups(Some(filter))
            .await
            .unwrap()
            .first()
        {
            Some(group) => group.id,
            None => self
                .handler
                .create_group(lldap_domain::requests::CreateGroupRequest {
                    display_name: name.into(),
                    ..Default::default()
                })
                .await
                .unwrap(),
        }
    }

    async fn set_password(&self, name: &str, password: &str) {
        let credentials = ValidationResults {
            user: UserId::new(name),
            permission: Permission::Regular,
            scope: CredentialScope::Full,
        };
        register_password(
            &self.handler,
            &credentials,
            UserId::new(name),
            &password.into(),
        )
        .await
        .unwrap();
    }

    async fn register(&self) -> String {
        let response = self
            .call(TestRequest::post().uri("/oauth/register").set_json(json!({
                "client_name": "Test <client>",
                "redirect_uris": [REDIRECT_URI],
            })))
            .await;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
        response.json()["client_id"].as_str().unwrap().to_owned()
    }

    async fn authorize(&self, query: &str, session: Option<&Cookie<'static>>) -> Response {
        let mut request = TestRequest::get().uri(&format!("/oauth/authorize?{query}"));
        if let Some(session) = session {
            request = request.cookie(session.clone());
        }
        self.call(request).await
    }

    async fn post_login(
        &self,
        request: &str,
        name: &str,
        password: &str,
        origin: &str,
    ) -> Response {
        self.call(
            TestRequest::post()
                .uri("/oauth/login")
                .insert_header((header::ORIGIN, origin))
                .set_form([
                    ("request", request),
                    ("username", name),
                    ("password", password),
                ]),
        )
        .await
    }

    /// Logs in through the page of the flow, and returns the session cookie.
    async fn login(&self, client_id: &str, name: &str) -> Cookie<'static> {
        let query = authorize_query(client_id, &[]);
        let page = self.authorize(&query, None).await;
        assert!(page.body.contains("type=\"password\""), "{}", page.body);
        let origin = self.config.http_url.0.origin().ascii_serialization();
        let response = self
            .post_login(&page.request_field(), name, PASSWORD, &origin)
            .await;
        assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
        response
            .cookies
            .iter()
            .find(|cookie| cookie.name() == "token")
            .unwrap()
            .clone()
    }

    async fn decide(&self, field: &str, session: &Cookie<'static>, decision: &str) -> Response {
        self.call(
            TestRequest::post()
                .uri("/oauth/authorize")
                .cookie(session.clone())
                .set_form([("request", field), ("decision", decision)]),
        )
        .await
    }

    async fn get_code(&self, client_id: &str, session: &Cookie<'static>) -> String {
        let page = self
            .authorize(&authorize_query(client_id, &[]), Some(session))
            .await;
        let response = self.decide(&page.request_field(), session, "approve").await;
        assert_eq!(response.location_parameter("state").unwrap(), "the state");
        response.location_parameter("code").unwrap()
    }

    async fn token(&self, form: &[(&str, &str)]) -> Response {
        self.call(TestRequest::post().uri("/oauth/token").set_form(form))
            .await
    }

    async fn exchange(&self, client_id: &str, code: &str) -> Response {
        self.token(&code_form(client_id, code)).await
    }

    async fn refresh(&self, client_id: &str, refresh_token: &str) -> Response {
        self.token(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", refresh_token),
        ])
        .await
    }

    pub async fn connect(&self, name: &str) -> (String, Cookie<'static>, Tokens) {
        let client_id = self.register().await;
        let session = self.login(&client_id, name).await;
        let code = self.get_code(&client_id, &session).await;
        let tokens = tokens(&self.exchange(&client_id, &code).await);
        (client_id, session, tokens)
    }

    /// Asks for a connection that may change the directory. The user checks the box that allows
    /// it, or not.
    async fn get_code_to_write(
        &self,
        client_id: &str,
        session: &Cookie<'static>,
        allow: bool,
    ) -> String {
        let query = authorize_query(client_id, &[("scope", Some(READ_AND_WRITE))]);
        let page = self.authorize(&query, Some(session)).await;
        assert!(page.body.contains("name=\"write\""), "{}", page.body);
        let field = page.request_field();
        let mut form = vec![("request", field.as_str()), ("decision", "approve")];
        if allow {
            form.push(("write", "yes"));
        }
        let request = TestRequest::post()
            .uri("/oauth/authorize")
            .cookie(session.clone())
            .set_form(form);
        self.call(request).await.location_parameter("code").unwrap()
    }

    /// A connection that may also change the directory.
    pub async fn connect_to_write(&self, name: &str) -> Tokens {
        let client_id = self.register().await;
        let session = self.login(&client_id, name).await;
        let code = self.get_code_to_write(&client_id, &session, true).await;
        tokens_with_scope(&self.exchange(&client_id, &code).await, READ_AND_WRITE)
    }

    async fn tool_names(&self, access_token: &str) -> Vec<String> {
        let response = self
            .call(
                TestRequest::post()
                    .uri("/mcp")
                    .insert_header((header::AUTHORIZATION, format!("Bearer {access_token}")))
                    .insert_header((header::ACCEPT, "application/json, text/event-stream"))
                    .set_json(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })),
            )
            .await;
        response.json()["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn is_valid(&self, access_token: &str) -> bool {
        let response = self
            .call(
                TestRequest::post()
                    .uri("/mcp")
                    .insert_header((header::AUTHORIZATION, format!("Bearer {access_token}")))
                    .insert_header((header::ACCEPT, "application/json, text/event-stream"))
                    .set_json(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })),
            )
            .await;
        match response.status {
            StatusCode::OK => true,
            StatusCode::UNAUTHORIZED => false,
            status => panic!("{status} {}", response.body),
        }
    }

    async fn connections(&self, session: &Cookie<'static>) -> Vec<Value> {
        let response = self
            .call(
                TestRequest::get()
                    .uri("/oauth/connections")
                    .cookie(session.clone()),
            )
            .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        response.json().as_array().unwrap().clone()
    }

    /// As if the refresh token had been replaced that long ago.
    async fn age_rotation(&self, refresh_token: &str, age: Duration) {
        let result = model::OauthTokens::update_many()
            .col_expr(
                OauthTokensColumn::RotationDate,
                Expr::value(Utc::now().naive_utc() - age),
            )
            .filter(OauthTokensColumn::RefreshTokenHash.eq(hash_secret(refresh_token)))
            .exec(&self.pool)
            .await
            .unwrap();
        assert_eq!(result.rows_affected, 1);
    }
}

fn code_form<'a>(client_id: &'a str, code: &'a str) -> [(&'static str, &'a str); 5] {
    [
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("code", code),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", VERIFIER),
    ]
}

fn with<'a>(
    mut form: [(&'static str, &'a str); 5],
    name: &str,
    value: &'a str,
) -> [(&'static str, &'a str); 5] {
    form.iter_mut().find(|(key, _)| *key == name).unwrap().1 = value;
    form
}

fn authorize_query(client_id: &str, changes: &[(&str, Option<&str>)]) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in [
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("response_type", "code"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("state", "the state"),
    ] {
        if !changes.iter().any(|(changed, _)| *changed == key) {
            query.append_pair(key, value);
        }
    }
    for (key, value) in changes {
        if let Some(value) = value {
            query.append_pair(key, value);
        }
    }
    query.finish()
}

fn tokens(response: &Response) -> Tokens {
    tokens_with_scope(response, "lldap:read")
}

fn tokens_with_scope(response: &Response, scope: &str) -> Tokens {
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(response.header("cache-control"), "no-store");
    let body = response.json();
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], scope);
    Tokens {
        access: body["access_token"].as_str().unwrap().to_owned(),
        refresh: body["refresh_token"].as_str().unwrap().to_owned(),
    }
}

fn assert_invalid_grant(response: &Response) {
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.json()["error"], "invalid_grant");
}

#[actix_web::test]
async fn metadata() {
    let server = TestServer::with_config(|config| {
        config.http_url.0 = Url::parse("https://example.com/ldap/").unwrap();
    })
    .await;
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-authorization-server/ldap",
    ] {
        let response = server
            .call(
                TestRequest::get()
                    .uri(path)
                    .insert_header((header::HOST, "evil.example.org"))
                    .insert_header(("x-forwarded-host", "evil.example.org")),
            )
            .await;
        let metadata = response.json();
        assert_eq!(metadata["issuer"], "https://example.com/ldap");
        assert_eq!(
            metadata["token_endpoint"],
            "https://example.com/ldap/oauth/token"
        );
        assert_eq!(
            metadata["code_challenge_methods_supported"],
            json!(["S256"])
        );
        assert_eq!(response.header("access-control-allow-origin"), "*");
    }
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource/ldap/mcp",
    ] {
        let metadata = server.call(TestRequest::get().uri(path)).await.json();
        assert_eq!(metadata["resource"], "https://example.com/ldap/mcp");
        assert_eq!(
            metadata["authorization_servers"],
            json!(["https://example.com/ldap"])
        );
    }
    for path in [
        "/.well-known/oauth-authorization-server/other",
        "/.well-known/oauth-protected-resource/other",
        "/.well-known/openid-configuration",
        "/oauth",
        "/oauth/other",
    ] {
        let response = server.call(TestRequest::get().uri(path)).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "{path}");
    }
    let response = server.call(TestRequest::get().uri("/users")).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body.contains("<div id=\"root\">"));
}

#[actix_web::test]
async fn unusable_address() {
    // Without the scheme, the name of the host is read as one.
    let server = TestServer::with_config(|config| {
        config.http_url.0 = Url::parse("ldap.example.com:17170").unwrap();
    })
    .await;
    let response = server.call(TestRequest::get().uri("/mcp")).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn disabled() {
    let server = TestServer::with_config(|config| config.mcp_options.enabled = false).await;
    for path in [
        "/mcp",
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/openid-configuration",
        "/oauth/authorize",
        "/oauth/connections",
    ] {
        let response = server.call(TestRequest::get().uri(path)).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "{path}");
    }
    let response = server
        .call(TestRequest::post().uri("/oauth/register"))
        .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn pages_are_protected() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client_id = server.register().await;
    let session = server.login(&client_id, "bob").await;
    let query = authorize_query(&client_id, &[]);
    for page in [
        server.authorize(&query, None).await,
        server.authorize(&query, Some(&session)).await,
    ] {
        assert_eq!(page.status, StatusCode::OK);
        assert_eq!(page.header("x-frame-options"), "DENY");
        let policy = page.header("content-security-policy");
        assert!(policy.contains("default-src 'none'"), "{policy}");
        assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
        assert!(!policy.contains("unsafe"), "{policy}");
        let (_, nonce) = policy.split_once("script-src 'nonce-").unwrap();
        let nonce = nonce.split_once('\'').unwrap().0;
        assert!(page.body.contains(&format!("<script nonce=\"{nonce}\">")));
        assert!(page.body.contains("Test &lt;client&gt;"));
        assert!(!page.body.contains("<client>"));
        assert!(!page.headers.contains_key("access-control-allow-origin"));
    }
}

#[actix_web::test]
async fn login_failures() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client_id = server.register().await;
    let query = authorize_query(&client_id, &[]);
    let origin = "http://localhost:17170";
    for (name, password) in [("bob", "wrong"), ("nobody", PASSWORD)] {
        let response = server.post_login(&query, name, password, origin).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert!(response.body.contains("Wrong username or password"));
        assert!(response.cookies.is_empty());
    }
    // Another site must not be able to log the user in as someone else.
    let response = server
        .post_login(&query, "bob", PASSWORD, "https://evil.example.org")
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert!(response.cookies.is_empty());
    let response = server
        .call(TestRequest::post().uri("/oauth/login").set_form([
            ("request", &*query),
            ("username", "bob"),
            ("password", PASSWORD),
        ]))
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn session_cookie_from_another_site() {
    let server = TestServer::new().await;
    let client_id = server.register().await;
    let uri = format!("/oauth/authorize?{}", authorize_query(&client_id, &[]));
    let page = server
        .call(
            TestRequest::get()
                .uri(&uri)
                .insert_header(("sec-fetch-site", "cross-site")),
        )
        .await;
    assert!(page.body.contains("http-equiv=\"refresh\""));
    assert!(!page.body.contains("type=\"password\""));
}

#[actix_web::test]
async fn untrusted_redirect_stays_here() {
    let server = TestServer::new().await;
    let client_id = server.register().await;
    for (client_id, redirect_uri) in [
        (client_id.as_str(), "https://evil.example.org/callback"),
        (client_id.as_str(), "http://localhost:33418/callback/"),
        (client_id.as_str(), "http://localhost:33418/callback?a=b"),
        (client_id.as_str(), "http://localhost:1/other"),
        (client_id.as_str(), "http://127.0.0.1:33418/callback"),
        ("unknown", REDIRECT_URI),
    ] {
        let query = authorize_query(client_id, &[("redirect_uri", Some(redirect_uri))]);
        let response = server.authorize(&query, None).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{redirect_uri}");
        assert!(!response.headers.contains_key("location"));
    }
}

#[actix_web::test]
async fn local_client_on_another_port() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client_id = server.register().await;
    let session = server.login(&client_id, "bob").await;
    let redirect_uri = "http://localhost:50123/callback";
    let query = authorize_query(&client_id, &[("redirect_uri", Some(redirect_uri))]);
    let page = server.authorize(&query, Some(&session)).await;
    assert!(page.body.contains("<strong>localhost:50123</strong>"));
    let response = server
        .decide(&page.request_field(), &session, "approve")
        .await;
    assert!(response.location().as_str().starts_with(redirect_uri));
    let code = response.location_parameter("code").unwrap();

    let form = with(code_form(&client_id, &code), "redirect_uri", redirect_uri);
    tokens(&server.token(&form).await);
}

#[actix_web::test]
async fn invalid_authorization_requests() {
    let server = TestServer::new().await;
    let client_id = server.register().await;
    for (change, error) in [
        (
            ("response_type", Some("token")),
            "unsupported_response_type",
        ),
        (("code_challenge", None), "invalid_request"),
        (("code_challenge", Some("short")), "invalid_request"),
        (("code_challenge_method", None), "invalid_request"),
        (("code_challenge_method", Some("plain")), "invalid_request"),
        (("scope", Some("lldap:admin")), "invalid_scope"),
        (
            ("resource", Some("https://other.example.com/mcp")),
            "invalid_target",
        ),
        (("prompt", Some("none")), "interaction_required"),
    ] {
        let response = server
            .authorize(&authorize_query(&client_id, &[change]), None)
            .await;
        assert!(response.location().as_str().starts_with(REDIRECT_URI));
        assert_eq!(response.location_parameter("error").unwrap(), error);
        assert_eq!(response.location_parameter("state").unwrap(), "the state");
        assert_eq!(
            response.location_parameter("iss").unwrap(),
            "http://localhost:17170"
        );
    }
}

#[actix_web::test]
async fn consent() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    server.add_user("eve", None).await;
    let client_id = server.register().await;
    let bob = server.login(&client_id, "bob").await;
    let eve = server.login(&client_id, "eve").await;
    let page = server
        .authorize(&authorize_query(&client_id, &[]), Some(&bob))
        .await;
    let field = page.request_field();

    let response = server.decide(&field, &bob, "deny").await;
    assert_eq!(
        response.location_parameter("error").unwrap(),
        "access_denied"
    );
    assert_eq!(response.location_parameter("code"), None);

    // A form made for someone else, or changed on the way.
    let (payload, signature) = field.split_once('.').unwrap();
    let mut request: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    request["redirect_uri"] = json!("https://evil.example.org");
    let forged = format!(
        "{}.{signature}",
        URL_SAFE_NO_PAD.encode(request.to_string())
    );
    for (field, session) in [(&field, &eve), (&forged, &bob), (&payload.to_owned(), &bob)] {
        let response = server.decide(field, session, "approve").await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert!(!response.headers.contains_key("location"));
    }

    // A second click gets a code too, and only the code that is used makes a connection.
    let codes = [
        server.decide(&field, &bob, "approve").await,
        server.decide(&field, &bob, "approve").await,
    ]
    .map(|response| response.location_parameter("code").unwrap());
    assert_eq!(server.connections(&bob).await.len(), 0);
    tokens(&server.exchange(&client_id, &codes[1]).await);
    assert_eq!(server.connections(&bob).await.len(), 1);

    // `prompt=login` is how the user switches to another account.
    for prompt in ["login", "login consent"] {
        let query = authorize_query(&client_id, &[("prompt", Some(prompt))]);
        let page = server.authorize(&query, Some(&bob)).await;
        assert!(page.body.contains("type=\"password\""));
        assert!(!page.request_field().contains("prompt"));
    }
}

#[actix_web::test]
async fn code_used_twice_revokes_the_connection() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client_id = server.register().await;
    let session = server.login(&client_id, "bob").await;
    let code = server.get_code(&client_id, &session).await;
    let first = tokens(&server.exchange(&client_id, &code).await);
    assert!(server.is_valid(&first.access).await);

    assert_invalid_grant(&server.exchange(&client_id, &code).await);
    assert!(!server.is_valid(&first.access).await);
    assert_invalid_grant(&server.refresh(&client_id, &first.refresh).await);
}

#[actix_web::test]
async fn invalid_code_exchanges() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client_id = server.register().await;
    let other_client = server.register().await;
    let session = server.login(&client_id, "bob").await;
    let code = server.get_code(&client_id, &session).await;
    let form = code_form(&client_id, &code);
    for (name, value) in [
        ("redirect_uri", "http://localhost:33418/other"),
        (
            "code_verifier",
            "another-code-verifier-that-is-also-long-enough",
        ),
        ("client_id", &other_client),
        ("code", "lldap_ac_unknown"),
    ] {
        assert_invalid_grant(&server.token(&with(form, name, value)).await);
    }
    let response = server.token(&with(form, "client_id", "unknown")).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.json()["error"], "invalid_client");
    let response = server.token(&with(form, "grant_type", "password")).await;
    assert_eq!(response.json()["error"], "unsupported_grant_type");
    let response = server.token(&form[..4]).await;
    assert_eq!(response.json()["error"], "invalid_request");
    let mut other_resource = form.to_vec();
    other_resource.push(("resource", "https://other.example.com/mcp"));
    let response = server.token(&other_resource).await;
    assert_eq!(response.json()["error"], "invalid_target");
    let response = server
        .call(
            TestRequest::post()
                .uri("/oauth/token")
                .insert_header((header::CONTENT_TYPE, "application/x-www-form-urlencoded"))
                .set_payload("code=a&code=b"),
        )
        .await;
    assert_eq!(response.json()["error"], "invalid_request");

    // None of these attempts has used up the code.
    tokens(&server.token(&form).await);

    let code = server.get_code(&client_id, &session).await;
    model::OauthGrants::update_many()
        .col_expr(
            OauthGrantsColumn::CodeExpiryDate,
            Expr::value(Utc::now().naive_utc() - Duration::seconds(1)),
        )
        .filter(OauthGrantsColumn::CodeHash.eq(hash_secret(&code)))
        .exec(&server.pool)
        .await
        .unwrap();
    assert_invalid_grant(&server.exchange(&client_id, &code).await);
}

#[actix_web::test]
async fn refreshing_only_replaces_one_pair() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let (client_id, session, first) = server.connect("bob").await;
    let code = server.get_code(&client_id, &session).await;
    let other = tokens(&server.exchange(&client_id, &code).await);

    let second = tokens(&server.refresh(&client_id, &first.refresh).await);
    for token in [&first.access, &second.access, &other.access] {
        assert!(server.is_valid(token).await);
    }
    let third = tokens(&server.refresh(&client_id, &second.refresh).await);
    tokens(&server.refresh(&client_id, &other.refresh).await);
    assert!(server.is_valid(&third.access).await);

    let other_client = server.register().await;
    assert_invalid_grant(&server.refresh(&other_client, &third.refresh).await);
    assert!(server.is_valid(&third.access).await);
}

#[actix_web::test]
async fn parallel_refresh_works_for_everyone() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let (client_id, _, first) = server.connect("bob").await;
    let responses =
        futures::future::join_all((0..8).map(|_| server.refresh(&client_id, &first.refresh))).await;
    let mut seen = HashSet::new();
    for response in &responses {
        let pair = tokens(response);
        assert!(server.is_valid(&pair.access).await);
        tokens(&server.refresh(&client_id, &pair.refresh).await);
        assert!(seen.insert(pair.access));
    }
}

#[actix_web::test]
async fn parallel_code_exchange_works_once() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client_id = server.register().await;
    let session = server.login(&client_id, "bob").await;
    let code = server.get_code(&client_id, &session).await;
    let responses =
        futures::future::join_all((0..4).map(|_| server.exchange(&client_id, &code))).await;
    let issued: Vec<_> = responses
        .iter()
        .filter(|response| response.status == StatusCode::OK)
        .map(tokens)
        .collect();
    assert_eq!(issued.len(), 1);
    // The others were a second use.
    assert!(!server.is_valid(&issued[0].access).await);
}

#[actix_web::test]
async fn replaced_refresh_token() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let (client_id, _, first) = server.connect("bob").await;
    let second = tokens(&server.refresh(&client_id, &first.refresh).await);
    tokens(&server.refresh(&client_id, &second.refresh).await);

    server
        .age_rotation(&first.refresh, Duration::minutes(59))
        .await;
    let late = tokens(&server.refresh(&client_id, &first.refresh).await);
    // Using it again doesn't extend the time.
    server
        .age_rotation(&first.refresh, Duration::minutes(61))
        .await;
    assert!(server.is_valid(&late.access).await);
    assert_invalid_grant(&server.refresh(&client_id, &first.refresh).await);
    // The other windows of the client stay connected.
    for token in [&first.access, &second.access, &late.access] {
        assert!(server.is_valid(token).await);
    }
    tokens(&server.refresh(&client_id, &late.refresh).await);
}

#[actix_web::test]
async fn revocation() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    server.add_user("eve", None).await;
    let revoke = |token: String| {
        server.call(
            TestRequest::post()
                .uri("/oauth/revoke")
                .set_form([("token", token)]),
        )
    };
    let (_, session, first) = server.connect("bob").await;
    let (_, _, second) = server.connect("bob").await;
    let (_, _, third) = server.connect("bob").await;
    assert_eq!(revoke("unknown".to_owned()).await.status, StatusCode::OK);
    assert_eq!(revoke(first.access.clone()).await.status, StatusCode::OK);
    assert_eq!(revoke(second.refresh).await.status, StatusCode::OK);
    assert!(!server.is_valid(&first.access).await);
    assert!(!server.is_valid(&second.access).await);
    assert!(server.is_valid(&third.access).await);

    let connections = server.connections(&session).await;
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0]["client_name"], "Test <client>");
    assert!(connections[0]["last_used_date"].is_string());
    let uri = format!(
        "/oauth/connections/{}",
        connections[0]["id"].as_str().unwrap()
    );
    let client_id = server.register().await;
    let eve = server.login(&client_id, "eve").await;
    assert_eq!(server.connections(&eve).await.len(), 0);
    let delete = |session: &Cookie<'static>| {
        server.call(TestRequest::delete().uri(&uri).cookie(session.clone()))
    };
    assert_eq!(delete(&eve).await.status, StatusCode::NOT_FOUND);
    assert!(server.is_valid(&third.access).await);
    let response = server.call(TestRequest::delete().uri(&uri)).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(delete(&session).await.status, StatusCode::NO_CONTENT);
    assert!(!server.is_valid(&third.access).await);
}

#[actix_web::test]
async fn password_change_revokes_the_connections_of_the_user() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    server.add_user("eve", None).await;
    let (client_id, session, bob) = server.connect("bob").await;
    let (_, _, eve) = server.connect("eve").await;
    let page = server
        .authorize(&authorize_query(&client_id, &[]), Some(&session))
        .await;
    server.set_password("bob", "another password").await;
    assert!(!server.is_valid(&bob.access).await);
    assert_invalid_grant(&server.refresh(&client_id, &bob.refresh).await);
    assert!(server.is_valid(&eve.access).await);
    // Neither does a consent page from before the change work.
    let response = server
        .decide(&page.request_field(), &session, "approve")
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn deleted_user() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let (client_id, _, tokens) = server.connect("bob").await;
    server
        .handler
        .delete_user(&UserId::new("bob"))
        .await
        .unwrap();
    assert!(!server.is_valid(&tokens.access).await);
    assert_invalid_grant(&server.refresh(&client_id, &tokens.refresh).await);
}

#[actix_web::test]
async fn tokens_only_work_where_they_belong() {
    let server = TestServer::new().await;
    server.add_user("bob", Some("lldap_admin")).await;
    let (_, session, tokens) = server.connect("bob").await;
    let graphql = |token: &str| {
        server.call(
            TestRequest::post()
                .uri("/api/graphql")
                .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
                .set_json(json!({ "query": "{ users { id } }" })),
        )
    };
    assert_eq!(graphql(session.value()).await.status, StatusCode::OK);
    for token in [&tokens.access, &tokens.refresh] {
        assert_eq!(graphql(token).await.status, StatusCode::UNAUTHORIZED);
        for path in ["/auth/refresh", "/oauth/connections"] {
            let response = server
                .call(
                    TestRequest::get()
                        .uri(path)
                        .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
                        .cookie(Cookie::new("refresh_token", token.clone())),
                )
                .await;
            assert!(response.status.is_client_error(), "{path}");
        }
    }
    assert!(!server.is_valid(session.value()).await);
    assert!(!server.is_valid(&tokens.refresh).await);
}

#[actix_web::test]
async fn token_for_another_address() {
    let mut server = TestServer::new().await;
    server.add_user("bob", None).await;
    let (_, _, tokens) = server.connect("bob").await;
    server.config.http_url.0 = Url::parse("https://ldap.example.com").unwrap();
    server.service = OAuthService::from_config(&server.config, server.pool.clone()).unwrap();
    assert!(!server.is_valid(&tokens.access).await);
}

#[actix_web::test]
async fn registration_limits() {
    let server =
        TestServer::with_config(|config| config.mcp_options.client_registrations_per_hour = 2)
            .await;
    let register = |body: Value| {
        server.call(
            TestRequest::post()
                .uri("/oauth/register")
                // From an address that isn't a trusted proxy, so it must not reset the count.
                .insert_header(("x-forwarded-for", uuid::Uuid::new_v4().to_string()))
                .set_json(body),
        )
    };
    for redirect_uris in [
        json!([]),
        json!(["http://example.com/callback"]),
        json!(["javascript:alert(1)"]),
        json!([
            REDIRECT_URI,
            REDIRECT_URI,
            REDIRECT_URI,
            REDIRECT_URI,
            REDIRECT_URI,
            REDIRECT_URI
        ]),
    ] {
        let response = register(json!({ "redirect_uris": redirect_uris })).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.json()["error"], "invalid_redirect_uri");
    }
    let valid = json!({ "redirect_uris": [REDIRECT_URI] });
    for status in [
        StatusCode::CREATED,
        StatusCode::CREATED,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        assert_eq!(register(valid.clone()).await.status, status);
    }
    let count = model::OauthClients::find().count(&server.pool).await;
    assert_eq!(count.unwrap(), 2);
}

#[actix_web::test]
async fn secrets_are_stored_hashed() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client_id = server.register().await;
    let session = server.login(&client_id, "bob").await;
    let code = server.get_code(&client_id, &session).await;
    let pair = tokens(&server.exchange(&client_id, &code).await);
    let stored = format!(
        "{:?} {:?}",
        model::OauthGrants::find().all(&server.pool).await.unwrap(),
        model::OauthTokens::find().all(&server.pool).await.unwrap(),
    );
    for secret in [&code, &pair.access, &pair.refresh] {
        assert!(!stored.contains(secret.as_str()));
        assert!(stored.contains(&hash_secret(secret)));
    }
}

#[actix_web::test]
async fn cleanup() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let (client_id, _, first) = server.connect("bob").await;
    let (old_client, _, _) = server.connect("bob").await;
    let abandoned = server.register().await;
    tokens(&server.refresh(&client_id, &first.refresh).await);
    let past = || Expr::value(Utc::now().naive_utc() - Duration::days(1));

    let count = async || {
        (
            model::OauthClients::find()
                .count(&server.pool)
                .await
                .unwrap(),
            model::OauthGrants::find()
                .count(&server.pool)
                .await
                .unwrap(),
            model::OauthTokens::find()
                .count(&server.pool)
                .await
                .unwrap(),
        )
    };
    store::cleanup(&server.pool).await.unwrap();
    assert_eq!(count().await, (3, 2, 3));

    // Expired codes don't matter once there are tokens.
    model::OauthGrants::update_many()
        .col_expr(OauthGrantsColumn::CodeExpiryDate, past())
        .exec(&server.pool)
        .await
        .unwrap();
    let old_grant = model::OauthGrants::find()
        .filter(OauthGrantsColumn::ClientId.eq(&old_client))
        .one(&server.pool)
        .await
        .unwrap()
        .unwrap();
    model::OauthTokens::update_many()
        .col_expr(OauthTokensColumn::RefreshExpiryDate, past())
        .col_expr(OauthTokensColumn::AccessExpiryDate, past())
        .filter(OauthTokensColumn::GrantId.eq(old_grant.grant_id))
        .exec(&server.pool)
        .await
        .unwrap();
    model::OauthClients::update_many()
        .col_expr(OauthClientsColumn::ExpiryDate, past())
        .filter(OauthClientsColumn::ClientId.is_in([&abandoned, &client_id]))
        .exec(&server.pool)
        .await
        .unwrap();
    store::cleanup(&server.pool).await.unwrap();
    // The replaced token is still there, and so is the client that has a connection.
    assert_eq!(count().await, (2, 1, 2));
    tokens(&server.refresh(&client_id, &first.refresh).await);
}

#[actix_web::test]
async fn cross_origin_requests() {
    let server = TestServer::new().await;
    for path in ["/oauth/token", "/oauth/register", "/oauth/revoke", "/mcp"] {
        let response = server
            .call(
                TestRequest::with_uri(path)
                    .method(actix_web::http::Method::OPTIONS)
                    .insert_header((header::ORIGIN, "https://client.example.com")),
            )
            .await;
        assert_eq!(response.status, StatusCode::NO_CONTENT, "{path}");
        assert_eq!(response.header("access-control-allow-origin"), "*");
        let allowed = response.header("access-control-allow-headers");
        for name in [
            "Authorization",
            "Mcp-Protocol-Version",
            "Mcp-Method",
            "Mcp-Name",
        ] {
            assert!(allowed.contains(name), "{path}: {allowed}");
        }
    }
    // These use the cookie.
    for path in ["/oauth/connections", "/oauth/authorize"] {
        let response = server.call(TestRequest::get().uri(path)).await;
        assert!(!response.headers.contains_key("access-control-allow-origin"));
    }
}

#[actix_web::test]
async fn large_bodies() {
    let server = TestServer::new().await;
    let response = server
        .call(
            TestRequest::post()
                .uri("/oauth/register")
                .set_payload(web::Bytes::from(vec![b' '; 20_000])),
        )
        .await;
    assert_eq!(response.json()["error"], "invalid_request");
}

#[actix_web::test]
async fn pages_under_a_path() {
    let server = TestServer::with_config(|config| {
        config.http_url.0 = Url::parse("https://example.com/ldap").unwrap();
    })
    .await;
    server.add_user("bob", None).await;
    let client_id = server.register().await;
    let query = authorize_query(&client_id, &[]);
    let page = server.authorize(&query, None).await;
    assert!(page.body.contains("action=\"/ldap/oauth/login\""));
    let response = server
        .post_login(
            &page.request_field(),
            "bob",
            PASSWORD,
            "https://example.com",
        )
        .await;
    assert!(
        response
            .header("location")
            .starts_with("/ldap/oauth/authorize?")
    );
    let session = server.login(&client_id, "bob").await;
    let page = server.authorize(&query, Some(&session)).await;
    assert!(page.body.contains("action=\"/ldap/oauth/authorize\""));
    assert!(page.body.contains("href=\"/ldap/oauth/authorize?"));
}

#[actix_web::test]
async fn changes_need_their_own_consent() {
    let server = TestServer::new().await;
    server.add_user("admin", Some("lldap_admin")).await;
    server.add_user("bob", None).await;
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let metadata = server.call(TestRequest::get().uri(path)).await.json();
        assert_eq!(
            metadata["scopes_supported"],
            json!(["lldap:read", "lldap:write"])
        );
    }
    let client_id = server.register().await;
    let session = server.login(&client_id, "admin").await;

    // A client that doesn't ask to change anything gets no such choice.
    let page = server
        .authorize(&authorize_query(&client_id, &[]), Some(&session))
        .await;
    assert!(!page.body.contains("name=\"write\""), "{}", page.body);
    assert!(page.body.contains("It will not be able to change anything"));

    let query = authorize_query(&client_id, &[("scope", Some(READ_AND_WRITE))]);
    let page = server.authorize(&query, Some(&session)).await;
    assert!(!page.body.contains("It will not be able to change anything"));
    assert!(
        page.body
            .contains("create groups and change who is in them")
    );
    assert!(!page.body.contains("checked"), "{}", page.body);
    let bob = server.login(&client_id, "bob").await;
    let page = server.authorize(&query, Some(&bob)).await;
    assert!(page.body.contains("Only administrators can do that"));

    // The box is not checked: the connection only reads.
    let code = server.get_code_to_write(&client_id, &session, false).await;
    let read = tokens(&server.exchange(&client_id, &code).await);
    let read_tools = server.tool_names(&read.access).await;
    assert_eq!(read_tools.len(), 6);
    assert!(!read_tools.contains(&"create_group".to_owned()));
    // And it cannot get more with its refresh token.
    let response = server
        .token(&[
            ("grant_type", "refresh_token"),
            ("client_id", &client_id),
            ("refresh_token", &read.refresh),
            ("scope", READ_AND_WRITE),
        ])
        .await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.body
    );
    let read = tokens(&server.refresh(&client_id, &read.refresh).await);
    assert_eq!(server.tool_names(&read.access).await.len(), 6);

    let code = server.get_code_to_write(&client_id, &session, true).await;
    let write = tokens_with_scope(&server.exchange(&client_id, &code).await, READ_AND_WRITE);
    let write_tools = server.tool_names(&write.access).await;
    assert_eq!(write_tools.len(), 9);
    assert!(write_tools.contains(&"create_group".to_owned()));
    let write = tokens_with_scope(
        &server.refresh(&client_id, &write.refresh).await,
        READ_AND_WRITE,
    );
    assert_eq!(server.tool_names(&write.access).await.len(), 9);
    let scopes: Vec<_> = server
        .connections(&session)
        .await
        .iter()
        .map(|connection| connection["scope"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(scopes.len(), 2);
    assert!(scopes.contains(&"lldap:read".to_owned()));
    assert!(scopes.contains(&READ_AND_WRITE.to_owned()));

    // A client that only asks to write still gets the tools that read, with the box or without.
    let query = authorize_query(&client_id, &[("scope", Some("lldap:write"))]);
    let page = server.authorize(&query, Some(&session)).await;
    let field = page.request_field();
    let response = server.decide(&field, &session, "approve").await;
    let code = response.location_parameter("code").unwrap();
    tokens(&server.exchange(&client_id, &code).await);
    let approve_to_write = async |field: &str| {
        let form = [
            ("request", field),
            ("decision", "approve"),
            ("write", "yes"),
        ];
        let request = TestRequest::post()
            .uri("/oauth/authorize")
            .cookie(session.clone())
            .set_form(form);
        let code = server.call(request).await.location_parameter("code");
        server.exchange(&client_id, &code.unwrap()).await
    };
    let write = tokens_with_scope(&approve_to_write(&field).await, READ_AND_WRITE);
    assert_eq!(server.tool_names(&write.access).await.len(), 9);

    // The box does nothing for a client that didn't ask to change anything.
    let page = server
        .authorize(&authorize_query(&client_id, &[]), Some(&session))
        .await;
    let read = tokens(&approve_to_write(&page.request_field()).await);
    assert_eq!(server.tool_names(&read.access).await.len(), 6);
}
