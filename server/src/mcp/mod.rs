//! The MCP server: access to the directory for AI clients, on behalf of a user. They read it, and
//! change groups when the user allowed that.
//!
//! This module handles HTTP and authentication, `server` the protocol, `tools` the content.
//! See docs/mcp.md, also for how to add a tool.

mod directory;
mod response;
mod server;
mod tools;

use crate::{
    oauth::{OAuthService, insert_cors_headers, protocol::Scopes},
    tcp_backend_handler::TcpBackendHandler,
    tcp_server::AppState,
};
use actix_web::{
    HttpRequest, HttpResponse, HttpResponseBuilder,
    http::{Method, StatusCode, header},
    web,
};
use directory::Directory;
use http_body_util::{BodyExt, Full};
use lldap_domain_handlers::handler::BackendHandler;
use lldap_domain_model::error::DomainError;
use rmcp::{
    model::ErrorCode,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};
use serde::Deserialize;
use serde_json::json;
use server::McpServer;
use std::sync::Arc;
use tracing::{error, info};

const MAX_REQUEST_SIZE: usize = 256 * 1024;

fn unauthorized(service: &OAuthService, reason: &str, has_token: bool) -> HttpResponse {
    info!(reason, "MCP request rejected");
    let error = if has_token {
        "error=\"invalid_token\", "
    } else {
        ""
    };
    // Clients ask for the scopes named here before the ones of the metadata. The user still
    // chooses on the consent page whether the connection may change anything.
    HttpResponse::Unauthorized()
        .insert_header((
            header::WWW_AUTHENTICATE,
            format!(
                "Bearer {error}resource_metadata=\"{}\", scope=\"{}\"",
                service.address.resource_metadata_url(),
                Scopes::all()
            ),
        ))
        .json(json!({
            "error": "invalid_token",
            "error_description": "Log in to connect to this server",
        }))
}

fn internal_error(e: impl std::fmt::Display) -> HttpResponse {
    error!("MCP request failed: {e}");
    HttpResponse::InternalServerError().json(json!({ "error": "server_error" }))
}

fn bearer_token(request: &HttpRequest) -> Option<&str> {
    let value = request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
        .filter(|token| !token.is_empty())
}

/// Finds out who is calling. The groups are read on each request, so a user who was deleted or lost
/// their rights loses them here at once.
async fn authenticate<Backend>(
    state: &AppState<Backend>,
    service: &OAuthService,
    request: &HttpRequest,
) -> Result<McpServer<Backend>, HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + Clone + 'static,
{
    let token =
        bearer_token(request).ok_or_else(|| unauthorized(service, "no bearer token", false))?;
    let grant = service
        .store
        .authenticate(token)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| unauthorized(service, "unknown or expired token", true))?;
    if !service.address.is_resource(&grant.resource) {
        return Err(unauthorized(
            service,
            "the token was issued for another address, http_url has changed",
            true,
        ));
    }
    let credentials = match state
        .backend_handler
        .get_permissions_for_user(grant.user_id)
        .await
    {
        Ok(credentials) => credentials,
        Err(DomainError::EntityNotFound(_)) => {
            return Err(unauthorized(service, "the user no longer exists", true));
        }
        Err(e) => return Err(internal_error(e)),
    };
    Ok(McpServer {
        directory: Directory::new(state.backend_handler.clone(), credentials),
        client_id: grant.client_id,
        client_name: grant.client_name,
        scopes: grant.scopes,
    })
}

/// The protocol library uses a newer version of the `http` crate than actix.
fn convert_request(
    request: &HttpRequest,
    body: web::Bytes,
) -> http::Result<http::Request<Full<web::Bytes>>> {
    let mut builder = http::Request::builder()
        .method(request.method().as_str())
        .uri("/mcp")
        // The library refuses a request without one, even when it doesn't check it.
        .header(http::header::HOST, "localhost");
    for (name, value) in request.headers() {
        // The token has done its job, nothing further needs it.
        if ![header::AUTHORIZATION, header::COOKIE, header::HOST].contains(name) {
            builder = builder.header(name.as_str(), value.as_bytes());
        }
    }
    builder.body(Full::new(body))
}

#[derive(Deserialize)]
struct JsonRpcError {
    code: i32,
}

#[derive(Deserialize)]
struct JsonRpcResponse {
    error: Option<JsonRpcError>,
}

/// The message of the error stays out of the log: the library quotes the request in it, and the
/// values there are personal data.
fn log_rejection<Backend>(server: &McpServer<Backend>, status: StatusCode, body: &[u8]) {
    let code = serde_json::from_slice::<JsonRpcResponse>(body)
        .ok()
        .and_then(|response| response.error)
        .map(|error| error.code);
    if code.is_none() && status.is_success() {
        return;
    }
    let reason = match code.map(ErrorCode) {
        Some(ErrorCode::PARSE_ERROR) => "not valid JSON",
        Some(ErrorCode::INVALID_REQUEST) => "invalid request",
        Some(ErrorCode::METHOD_NOT_FOUND) => "unknown method",
        Some(ErrorCode::INVALID_PARAMS) => "invalid parameters",
        Some(ErrorCode::UNSUPPORTED_PROTOCOL_VERSION) => "unsupported protocol version",
        Some(ErrorCode::HEADER_MISMATCH) => "headers differ from the body",
        Some(ErrorCode::INTERNAL_ERROR) => "internal error",
        Some(_) => "protocol error",
        None => "HTTP error",
    };
    info!(
        user = %server.directory.user(),
        client_id = %server.client_id,
        status = status.as_u16(),
        code,
        reason,
        "MCP request rejected"
    );
}

async fn post<Backend>(
    state: &AppState<Backend>,
    service: &OAuthService,
    request: &HttpRequest,
    body: web::Bytes,
) -> Result<HttpResponse, HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + Clone + 'static,
{
    let server = authenticate(state, service, request).await?;
    let request = convert_request(request, body).map_err(internal_error)?;
    // There are no sessions, so any instance of LLDAP can answer any request. The Host and Origin
    // checks of the library protect servers without authentication.
    let protocol = StreamableHttpService::new(
        {
            let server = server.clone();
            move || Ok(server.clone())
        },
        Arc::new(NeverSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .disable_allowed_hosts(),
    );
    let (parts, body) = protocol.handle(request).await.into_parts();
    let status = StatusCode::from_u16(parts.status.as_u16()).map_err(internal_error)?;
    let mut response = HttpResponseBuilder::new(status);
    for (name, value) in &parts.headers {
        response.append_header((name.as_str(), value.as_bytes()));
    }
    let is_stream = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"text/event-stream"));
    if is_stream {
        return Ok(response.streaming(body.into_data_stream()));
    }
    let body = body.collect().await.map_err(internal_error)?.to_bytes();
    log_rejection(&server, status, &body);
    Ok(response.body(body))
}

async fn handle<Backend>(
    state: web::Data<AppState<Backend>>,
    service: web::Data<OAuthService>,
    request: HttpRequest,
    body: Result<web::Bytes, actix_web::Error>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + Clone + 'static,
{
    let mut response = match *request.method() {
        Method::OPTIONS => HttpResponse::NoContent().finish(),
        Method::POST => match body {
            Ok(body) => post(&state, &service, &request, body)
                .await
                .unwrap_or_else(|response| response),
            Err(e) => {
                info!(reason = %e, "MCP request rejected");
                e.error_response()
            }
        },
        // There is no stream of messages from the server, and no session to end.
        _ => HttpResponse::MethodNotAllowed()
            .insert_header((header::ALLOW, "POST, OPTIONS"))
            .finish(),
    };
    insert_cors_headers(response.headers_mut());
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// When disabled, the address answers with 404 rather than with the web interface.
pub fn configure<Backend>(cfg: &mut web::ServiceConfig, enabled: bool)
where
    Backend: TcpBackendHandler + BackendHandler + Clone + 'static,
{
    for path in ["/mcp", "/mcp/"] {
        let resource = web::resource(path);
        cfg.service(if enabled {
            resource
                .app_data(web::PayloadConfig::new(MAX_REQUEST_SIZE))
                .to(handle::<Backend>)
        } else {
            resource.to(HttpResponse::NotFound)
        });
    }
}

#[cfg(test)]
mod tests;
