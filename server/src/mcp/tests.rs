use super::response::MAX_RESPONSE_SIZE;
use crate::oauth::tests::{Response, TestServer};
use actix_web::{
    http::{Method, StatusCode, header},
    test::TestRequest,
};
use lldap_domain::{
    requests::{CreateAttributeRequest, CreateUserRequest, UpdateGroupRequest, UpdateUserRequest},
    types::{Attribute, AttributeType, JpegPhoto, UserId},
};
use lldap_domain_handlers::handler::{
    GroupBackendHandler, SchemaBackendHandler, UserBackendHandler,
};
use pretty_assertions::assert_eq;
use serde_json::{Value, json};

const V2025: &str = "2025-11-25";
const V2026: &str = "2026-07-28";

struct Client<'a> {
    server: &'a TestServer,
    token: String,
}

impl<'a> Client<'a> {
    async fn new(server: &'a TestServer, user: &str) -> Self {
        Self {
            server,
            token: server.connect(user).await.2.access,
        }
    }

    /// A connection that may change the directory, if the user may.
    async fn to_write(server: &'a TestServer, user: &str) -> Self {
        Self {
            server,
            token: server.connect_to_write(user).await.access,
        }
    }

    async fn send(&self, version: &str, method: &str, mut params: Value) -> Response {
        let mut request = TestRequest::post()
            .uri("/mcp")
            .insert_header((header::AUTHORIZATION, format!("Bearer {}", self.token)))
            .insert_header((header::ACCEPT, "application/json, text/event-stream"))
            .insert_header(("mcp-protocol-version", version));
        if version == V2026 {
            request = request.insert_header(("mcp-method", method));
            if let Some(name) = params["name"].as_str() {
                request = request.insert_header(("mcp-name", name));
            }
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {},
            });
        }
        self.server
            .call(
                request.set_json(
                    json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }),
                ),
            )
            .await
    }

    async fn result(&self, version: &str, method: &str, params: Value) -> Value {
        let response = self.send(version, method, params).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        assert_eq!(response.header("content-type"), "application/json");
        let body = response.json();
        assert!(body["result"].is_object(), "{body}");
        body["result"].clone()
    }

    async fn call(&self, tool: &str, arguments: Value) -> Value {
        let params = json!({ "name": tool, "arguments": arguments });
        self.result(V2025, "tools/call", params).await
    }

    async fn success(&self, tool: &str, arguments: Value) -> Value {
        let result = self.call(tool, arguments).await;
        assert_eq!(result["isError"], false, "{result}");
        let text = result["content"][0]["text"].as_str().unwrap();
        assert!(text.len() <= MAX_RESPONSE_SIZE, "{}", text.len());
        serde_json::from_str(text).unwrap()
    }

    async fn error(&self, tool: &str, arguments: Value) -> String {
        let result = self.call(tool, arguments).await;
        assert_eq!(result["isError"], true, "{result}");
        result["content"][0]["text"].as_str().unwrap().to_owned()
    }
}

fn ids(rows: &Value) -> Vec<&str> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
}

#[actix_web::test]
async fn unauthenticated() {
    let server = TestServer::new().await;
    let post = || TestRequest::post().uri("/mcp").set_json(json!({}));
    let metadata = "resource_metadata=\"http://localhost:17170/.well-known/oauth-protected-resource/mcp\", scope=\"lldap:read lldap:write\"";
    let response = server.call(post()).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.header("www-authenticate"),
        format!("Bearer {metadata}")
    );
    let response = server
        .call(post().insert_header((header::AUTHORIZATION, "Bearer unknown")))
        .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.header("www-authenticate"),
        format!("Bearer error=\"invalid_token\", {metadata}")
    );
    assert_eq!(
        response.header("access-control-expose-headers"),
        "WWW-Authenticate"
    );
}

#[actix_web::test]
async fn there_are_no_sessions() {
    let server = TestServer::new().await;
    for method in [Method::GET, Method::DELETE, Method::PUT] {
        let response = server
            .call(TestRequest::with_uri("/mcp").method(method))
            .await;
        assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.header("allow"), "POST, OPTIONS");
    }
}

#[actix_web::test]
async fn revision_2025() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client = Client::new(&server, "bob").await;
    for version in ["2025-03-26", "2025-06-18", V2025] {
        let result = client
            .result(
                version,
                "initialize",
                json!({
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "1" },
                }),
            )
            .await;
        assert_eq!(result["protocolVersion"], version);
        assert_eq!(result["serverInfo"]["name"], "lldap");
        let result = client.result(version, "tools/list", json!({})).await;
        assert_eq!(result["tools"].as_array().unwrap().len(), 6);
    }
    let notification = server
        .call(
            TestRequest::post()
                .uri("/mcp")
                .insert_header((header::AUTHORIZATION, format!("Bearer {}", client.token)))
                .insert_header((header::ACCEPT, "application/json, text/event-stream"))
                .set_json(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })),
        )
        .await;
    assert_eq!(notification.status, StatusCode::ACCEPTED);
}

#[actix_web::test]
async fn revision_2026() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client = Client::new(&server, "bob").await;
    let result = client.result(V2026, "server/discover", json!({})).await;
    let versions = result["supportedVersions"].as_array().unwrap();
    assert!(versions.contains(&json!(V2026)) && versions.contains(&json!(V2025)));
    let result = client.result(V2026, "tools/list", json!({})).await;
    assert_eq!(result["tools"].as_array().unwrap().len(), 6);
    let params = json!({ "name": "get_current_user", "arguments": {} });
    let result = client.result(V2026, "tools/call", params).await;
    assert_eq!(result["resultType"], "complete");
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"bob\"")
    );
}

#[actix_web::test]
async fn tool_definitions() {
    let server = TestServer::new().await;
    server.add_user("bob", None).await;
    let client = Client::new(&server, "bob").await;
    let result = client.result(V2025, "tools/list", json!({})).await;
    for tool in result["tools"].as_array().unwrap() {
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        for (name, property) in tool["inputSchema"]["properties"]
            .as_object()
            .into_iter()
            .flatten()
        {
            assert!(property["description"].is_string(), "{name}");
        }
    }
    let list_users = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "list_users")
        .unwrap();
    let limit = &list_users["inputSchema"]["properties"]["limit"];
    assert_eq!(
        (&limit["default"], &limit["minimum"], &limit["maximum"]),
        (&json!(50), &json!(1), &json!(500))
    );
    let response = client
        .send(V2025, "tools/call", json!({ "name": "delete_user" }))
        .await;
    assert_eq!(response.json()["error"]["code"], -32602);
}

#[actix_web::test]
async fn rights_follow_the_groups() {
    let server = TestServer::new().await;
    for (name, group) in [
        ("admin", Some("lldap_admin")),
        ("manager", Some("lldap_password_manager")),
        ("reader", Some("lldap_strict_readonly")),
        ("bob", Some("staff")),
    ] {
        server.add_user(name, group).await;
    }
    let staff = server.group_id("staff").await.0;
    for name in ["admin", "manager", "reader"] {
        let client = Client::new(&server, name).await;
        let me = client.success("get_current_user", json!({})).await;
        assert_eq!(me["id"], name);
        assert_eq!(me["can_read_whole_directory"], true);
        let users = client.success("list_users", json!({})).await;
        assert_eq!(users["total"], 4);
        client
            .success("get_user", json!({ "user_id": "bob" }))
            .await;
        client.success("list_groups", json!({})).await;
        let group = client
            .success("get_group", json!({ "group_id": staff }))
            .await;
        assert_eq!(ids(&group["members"]), ["bob"]);
    }

    let bob = Client::new(&server, "bob").await;
    let me = bob.success("get_current_user", json!({})).await;
    assert_eq!(me["can_read_whole_directory"], false);
    assert_eq!(me["groups"], json!([{ "id": staff, "name": "staff" }]));
    bob.success("get_user", json!({ "user_id": "BOB" })).await;
    bob.success("get_schema", json!({})).await;
    for (tool, arguments) in [
        ("list_users", json!({})),
        ("list_users", json!({ "group_name": "staff" })),
        ("list_groups", json!({})),
        ("get_group", json!({ "group_id": staff })),
        ("get_group", json!({ "group_id": 12345 })),
        ("get_user", json!({ "user_id": "admin" })),
        // The same answer, whether or not the user exists.
        ("get_user", json!({ "user_id": "nobody" })),
    ] {
        let error = bob.error(tool, arguments).await;
        assert!(error.contains("may only read their own account"), "{error}");
    }

    // The rights are those of now, not of when the connection was made.
    let admin = Client::new(&server, "admin").await;
    let group = server.group_id("lldap_admin").await;
    server
        .handler
        .remove_user_from_group(&UserId::new("admin"), group)
        .await
        .unwrap();
    admin.error("list_users", json!({})).await;
}

#[actix_web::test]
async fn invalid_arguments() {
    let server = TestServer::new().await;
    server.add_user("admin", Some("lldap_admin")).await;
    let client = Client::new(&server, "admin").await;
    for (tool, arguments, expected) in [
        ("get_user", json!({}), "user_id"),
        ("get_user", json!({ "user_id": 1 }), "invalid type"),
        ("get_user", json!({ "user_id": "nobody" }), "no user"),
        ("get_current_user", json!({ "a": 1 }), "unknown field"),
        ("list_users", json!({ "grop_id": 1 }), "unknown field"),
        ("list_users", json!({ "limit": 0 }), "between 1 and 500"),
        ("list_users", json!({ "limit": 501 }), "between 1 and 500"),
        ("list_users", json!({ "limit": "10" }), "invalid type"),
        ("list_users", json!({ "offset": -1 }), "invalid value"),
        ("list_users", json!({ "group_id": 12345 }), "no group"),
        (
            "list_users",
            json!({ "group_id": 99999999999_i64 }),
            "invalid value",
        ),
        ("list_users", json!({ "group_name": "staf" }), "no group"),
        (
            "list_users",
            json!({ "group_id": 1, "group_name": "lldap_admin" }),
            "not both",
        ),
        ("get_group", json!({ "group_id": 12345 }), "no group"),
        (
            "get_group",
            json!({ "group_id": "lldap_admin" }),
            "invalid type",
        ),
    ] {
        let error = client.error(tool, arguments.clone()).await;
        assert!(error.contains(expected), "{tool} {arguments}: {error}");
    }
}

#[actix_web::test]
async fn lists() {
    let server = TestServer::new().await;
    server.add_user("admin", Some("lldap_admin")).await;
    for name in ["dave", "carol", "bob"] {
        server.add_user(name, Some("staff")).await;
    }
    server
        .handler
        .update_user(UpdateUserRequest {
            user_id: UserId::new("carol"),
            display_name: Some("Кэрол Ёлкина".to_owned()),
            ..Default::default()
        })
        .await
        .unwrap();
    let client = Client::new(&server, "admin").await;

    let page = client.success("list_users", json!({ "limit": 3 })).await;
    assert_eq!(ids(&page["users"]), ["admin", "bob", "carol"]);
    assert_eq!(
        (&page["total"], &page["next_offset"]),
        (&json!(4), &json!(3))
    );
    let page = client
        .success("list_users", json!({ "limit": 3, "offset": 3 }))
        .await;
    assert_eq!(ids(&page["users"]), ["dave"]);
    assert_eq!(page["next_offset"], Value::Null);

    for (arguments, expected) in [
        (json!({ "search": "BOB@example" }), vec!["bob"]),
        (json!({ "search": "ёлкина" }), vec!["carol"]),
        (json!({ "search": "%" }), vec![]),
        (
            json!({ "group_name": "STAFF" }),
            vec!["bob", "carol", "dave"],
        ),
        (
            json!({ "group_name": "staff", "search": "the" }),
            vec!["bob", "dave"],
        ),
        (
            json!({ "group_id": server.group_id("lldap_admin").await.0 }),
            vec!["admin"],
        ),
    ] {
        let page = client.success("list_users", arguments).await;
        assert_eq!(ids(&page["users"]), expected);
        assert_eq!(page["total"], expected.len());
    }

    let page = client
        .success("list_groups", json!({ "search": "STA" }))
        .await;
    assert_eq!(page["total"], 1);
    assert_eq!(page["groups"][0]["name"], "staff");
    assert_eq!(page["groups"][0]["member_count"], 3);
    let group = client
        .success(
            "get_group",
            json!({ "group_id": page["groups"][0]["id"], "limit": 2 }),
        )
        .await;
    assert_eq!(ids(&group["members"]), ["bob", "carol"]);
    assert_eq!(
        (&group["total"], &group["next_offset"]),
        (&json!(3), &json!(2))
    );
}

fn attribute_request(
    name: &str,
    attribute_type: AttributeType,
    is_visible: bool,
) -> CreateAttributeRequest {
    CreateAttributeRequest {
        name: name.into(),
        attribute_type,
        is_list: false,
        is_visible,
        is_editable: false,
    }
}

#[actix_web::test]
async fn only_the_listed_fields() {
    let server = TestServer::new().await;
    server.add_user("admin", Some("lldap_admin")).await;
    server.add_user("bob", None).await;
    for (name, is_visible) in [("badge", true), ("secret_note", false)] {
        server
            .handler
            .add_user_attribute(attribute_request(name, AttributeType::String, is_visible))
            .await
            .unwrap();
    }
    let photo = JpegPhoto::for_tests();
    server
        .handler
        .update_user(UpdateUserRequest {
            user_id: UserId::new("bob"),
            insert_attributes: vec![
                Attribute {
                    name: "badge".into(),
                    value: "B-1".to_owned().into(),
                },
                Attribute {
                    name: "secret_note".into(),
                    value: "hidden".to_owned().into(),
                },
                Attribute {
                    name: "avatar".into(),
                    value: photo.clone().into(),
                },
            ],
            ..Default::default()
        })
        .await
        .unwrap();

    let admin = Client::new(&server, "admin").await;
    let user = admin.success("get_user", json!({ "user_id": "bob" })).await;
    let keys: Vec<_> = user.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "attributes",
            "creation_date",
            "display_name",
            "email",
            "first_name",
            "groups",
            "id",
            "last_name",
            "modified_date",
            "password_modified_date",
            "photos",
            "uuid"
        ]
    );
    assert_eq!(
        user["attributes"],
        json!({ "badge": "B-1", "secret_note": "hidden" })
    );
    assert_eq!(user["photos"], json!(["avatar"]));
    let page = admin
        .success(
            "list_users",
            json!({ "include_attributes": true, "search": "bob" }),
        )
        .await;
    assert_eq!(page["users"][0]["attributes"]["badge"], "B-1");
    let page = admin.success("list_users", json!({})).await;
    assert!(page["users"][1].get("attributes").is_none());

    // Regular users don't see hidden attributes, not even their own.
    let bob = Client::new(&server, "bob").await;
    let user = bob.success("get_user", json!({ "user_id": "bob" })).await;
    assert_eq!(user["attributes"], json!({ "badge": "B-1" }));
    let schema = bob.success("get_schema", json!({})).await.to_string();
    assert!(schema.contains("badge") && !schema.contains("secret_note"));
    let schema = admin.success("get_schema", json!({})).await.to_string();
    assert!(schema.contains("secret_note") && !schema.contains("password_hash"));

    let result = bob.call("get_user", json!({ "user_id": "bob" })).await;
    assert_eq!(result["content"].as_array().unwrap().len(), 1);
    let result = bob
        .call(
            "get_user",
            json!({ "user_id": "bob", "include_photos": true }),
        )
        .await;
    assert_eq!(result["content"][1]["type"], "image");
    assert_eq!(result["content"][1]["mimeType"], "image/jpeg");
    assert_eq!(result["content"][1]["data"], String::from(&photo));
}

#[actix_web::test]
async fn response_size() {
    let server = TestServer::new().await;
    server.add_user("admin", Some("lldap_admin")).await;
    for i in 0..60 {
        server
            .handler
            .create_user(CreateUserRequest {
                user_id: UserId::new(&format!("user{i:02}")),
                email: format!("user{i}@example.com").into(),
                attributes: vec![Attribute {
                    name: "first_name".into(),
                    value: "\"ю".repeat(1500).into(),
                }],
                ..Default::default()
            })
            .await
            .unwrap();
    }
    let client = Client::new(&server, "admin").await;
    let mut seen = Vec::new();
    let mut offset = json!(0);
    while !offset.is_null() {
        let page = client
            .success("list_users", json!({ "limit": 500, "offset": offset }))
            .await;
        seen.extend(ids(&page["users"]).into_iter().map(str::to_owned));
        assert_eq!(page["total"], 61);
        assert_eq!(page["truncated"], !page["next_offset"].is_null());
        offset = page["next_offset"].clone();
    }
    assert_eq!(seen.len(), 61);
    assert!(seen.is_sorted());

    let group = server.group_id("lldap_admin").await;
    server
        .handler
        .add_group_attribute(attribute_request("notes", AttributeType::String, true))
        .await
        .unwrap();
    server
        .handler
        .update_group(UpdateGroupRequest {
            group_id: group,
            display_name: None,
            delete_attributes: vec![],
            insert_attributes: vec![Attribute {
                name: "notes".into(),
                value: "x".repeat(60_000).into(),
            }],
        })
        .await
        .unwrap();
    let error = client
        .error("get_group", json!({ "group_id": group.0 }))
        .await;
    assert!(error.contains("include_attributes"), "{error}");
    let arguments = json!({ "group_id": group.0, "include_attributes": false });
    let result = client.success("get_group", arguments).await;
    assert_eq!(ids(&result["members"]), ["admin"]);

    server
        .handler
        .add_user_attribute(attribute_request("notes", AttributeType::String, true))
        .await
        .unwrap();
    let set_large = async |name: &str| {
        server
            .handler
            .update_user(UpdateUserRequest {
                user_id: UserId::new("admin"),
                insert_attributes: vec![Attribute {
                    name: name.into(),
                    value: "x".repeat(MAX_RESPONSE_SIZE).into(),
                }],
                ..Default::default()
            })
            .await
            .unwrap();
    };
    set_large("notes").await;
    let error = client
        .error("get_user", json!({ "user_id": "admin" }))
        .await;
    assert!(error.contains("include_attributes"), "{error}");
    let arguments = json!({ "user_id": "admin", "include_attributes": false });
    client.success("get_user", arguments.clone()).await;
    // This one is not a custom attribute, so there is nothing to leave out.
    set_large("first_name").await;
    for (tool, arguments) in [("get_user", arguments), ("get_current_user", json!({}))] {
        let error = client.error(tool, arguments).await;
        assert!(!error.contains("include_attributes"), "{error}");
    }
}

const WRITE_TOOLS: [&str; 3] = [
    "create_group",
    "add_user_to_group",
    "remove_user_from_group",
];

fn group_names(groups: &Value) -> Vec<&str> {
    groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["name"].as_str().unwrap())
        .collect()
}

#[actix_web::test]
async fn write_tool_definitions() {
    let server = TestServer::new().await;
    server.add_user("admin", Some("lldap_admin")).await;
    let client = Client::to_write(&server, "admin").await;
    let result = client.result(V2025, "tools/list", json!({})).await;
    let tools = result["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 9);
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let writes = WRITE_TOOLS.contains(&name);
        assert_eq!(tool["annotations"]["readOnlyHint"], !writes, "{name}");
        let description = tool["description"].as_str().unwrap();
        assert_eq!(description.starts_with("Changes the directory"), writes);
        assert_eq!(description.contains("Other systems take"), writes);
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
    let destructive: Vec<_> = tools
        .iter()
        .filter(|tool| tool["annotations"]["destructiveHint"] == true)
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(destructive, ["remove_user_from_group"]);
    for version in [V2025, V2026] {
        let method = if version == V2026 {
            "server/discover"
        } else {
            "initialize"
        };
        let params = json!({
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" },
        });
        let result = client.result(version, method, params).await;
        assert!(
            result["instructions"]
                .as_str()
                .unwrap()
                .contains("change the directory"),
            "{result}"
        );
    }

    // A connection that only reads doesn't have them, whoever the user is.
    let reader = Client::new(&server, "admin").await;
    let result = reader.result(V2025, "tools/list", json!({})).await;
    assert_eq!(result["tools"].as_array().unwrap().len(), 6);
    for tool in WRITE_TOOLS {
        let arguments = json!({ "name": "staff", "group_id": 1, "user_id": "admin" });
        let params = json!({ "name": tool, "arguments": arguments });
        let response = reader.send(V2025, "tools/call", params).await;
        assert_eq!(response.json()["error"]["code"], -32602, "{tool}");
    }
    let groups = reader.success("list_groups", json!({})).await;
    assert_eq!(group_names(&groups), ["lldap_admin"]);
}

#[actix_web::test]
async fn groups_are_created() {
    let server = TestServer::new().await;
    server.add_user("admin", Some("lldap_admin")).await;
    let client = Client::to_write(&server, "admin").await;
    let name = "Function\\SalesOperations";
    let group = client
        .success("create_group", json!({ "name": name }))
        .await;
    assert_eq!(group["name"], name);
    assert_eq!(group["member_count"], 0);
    let id = group["id"].as_i64().unwrap();
    assert_eq!(id, server.group_id(name).await.0 as i64);
    let read = client.success("get_group", json!({ "group_id": id })).await;
    assert_eq!(read["group"]["name"], name);
    assert_eq!(read["group"]["uuid"], group["uuid"]);
    assert_eq!(read["total"], 0);

    // The same name, also in another case, is not a second group.
    for duplicate in [name, "function\\salesoperations", "LLDAP_ADMIN"] {
        let error = client
            .error("create_group", json!({ "name": duplicate }))
            .await;
        assert!(error.contains("already a group"), "{error}");
        assert!(error.contains("Nothing was created"), "{error}");
    }
    let error = client.error("create_group", json!({ "name": name })).await;
    assert!(error.contains(&format!("its id is {id}")), "{error}");

    for (arguments, expected) in [
        (json!({}), "name"),
        (json!({ "name": 1 }), "invalid type"),
        (json!({ "name": "a", "members": [] }), "unknown field"),
        (json!({ "name": "" }), "must not be empty"),
        (json!({ "name": " staff" }), "must not be empty"),
        (json!({ "name": "a\nb" }), "invisible characters"),
        // It would look the same as the group that exists.
        (
            json!({ "name": "Function\\Sales\u{200b}Operations" }),
            "invisible characters",
        ),
        (json!({ "name": "\u{202e}staff" }), "invisible characters"),
        (json!({ "name": "a".repeat(256) }), "at most 255"),
        // These give rights by their name alone.
        (json!({ "name": "lldap_password_manager" }), "give rights"),
        (json!({ "name": "LLDAP_Strict_Readonly" }), "give rights"),
    ] {
        let error = client.error("create_group", arguments.clone()).await;
        assert!(error.contains(expected), "{arguments}: {error}");
    }
    let groups = client.success("list_groups", json!({})).await;
    assert_eq!(group_names(&groups), [name, "lldap_admin"]);
}

#[actix_web::test]
async fn members_are_added_and_removed() {
    let server = TestServer::new().await;
    server.add_user("admin", Some("lldap_admin")).await;
    server.add_user("bob", Some("staff")).await;
    server.add_user("carol", None).await;
    let client = Client::to_write(&server, "admin").await;
    let staff = server.group_id("staff").await.0;
    let members = async || {
        let group = client
            .success("get_group", json!({ "group_id": staff }))
            .await;
        ids(&group["members"])
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };

    let arguments = json!({ "group_id": staff, "user_id": "Carol" });
    let result = client.success("add_user_to_group", arguments.clone()).await;
    assert_eq!(
        result,
        json!({
            "group": { "id": staff, "name": "staff" },
            "user_id": "carol",
            "is_member": true,
            "changed": true,
        })
    );
    assert_eq!(members().await, ["bob", "carol"]);
    let result = client.success("add_user_to_group", arguments.clone()).await;
    assert_eq!(
        (&result["is_member"], &result["changed"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(members().await, ["bob", "carol"]);

    let result = client
        .success("remove_user_from_group", arguments.clone())
        .await;
    assert_eq!(
        (&result["is_member"], &result["changed"]),
        (&json!(false), &json!(true))
    );
    assert_eq!(members().await, ["bob"]);
    let result = client
        .success("remove_user_from_group", arguments.clone())
        .await;
    assert_eq!(
        (&result["is_member"], &result["changed"]),
        (&json!(false), &json!(false))
    );
    assert_eq!(members().await, ["bob"]);

    for tool in ["add_user_to_group", "remove_user_from_group"] {
        for (arguments, expected) in [
            (json!({ "group_id": staff }), "user_id"),
            (json!({ "user_id": "bob" }), "group_id"),
            (
                json!({ "group_id": "staff", "user_id": "bob" }),
                "invalid type",
            ),
            (json!({ "group_id": 12345, "user_id": "bob" }), "no group"),
            (json!({ "group_id": staff, "user_id": "nobody" }), "no user"),
            (
                json!({ "group_id": staff, "user_id": "bob", "group_name": "staff" }),
                "unknown field",
            ),
        ] {
            let error = client.error(tool, arguments.clone()).await;
            assert!(error.contains(expected), "{tool} {arguments}: {error}");
        }
    }
    assert_eq!(members().await, ["bob"]);
}

#[actix_web::test]
async fn system_groups_are_not_changed() {
    let server = TestServer::new().await;
    for (name, group) in [
        ("admin", Some("lldap_admin")),
        ("manager", Some("lldap_password_manager")),
        ("reader", Some("lldap_strict_readonly")),
        ("bob", None),
    ] {
        server.add_user(name, group).await;
    }
    let client = Client::to_write(&server, "admin").await;
    for (group, member) in [
        ("lldap_admin", "admin"),
        ("lldap_password_manager", "manager"),
        ("lldap_strict_readonly", "reader"),
    ] {
        let id = server.group_id(group).await.0;
        for (tool, user) in [
            ("add_user_to_group", "bob"),
            // Nor can the user add themselves, or take the rights away from someone.
            ("add_user_to_group", "admin"),
            ("remove_user_from_group", member),
        ] {
            let arguments = json!({ "group_id": id, "user_id": user });
            let error = client.error(tool, arguments).await;
            assert!(error.contains("give rights in LLDAP itself"), "{error}");
        }
        let read = client.success("get_group", json!({ "group_id": id })).await;
        assert_eq!(ids(&read["members"]), [member]);
    }
    let me = client
        .success("get_user", json!({ "user_id": "bob" }))
        .await;
    assert_eq!(me["groups"], json!([]));
}

#[actix_web::test]
async fn only_administrators_change_the_directory() {
    let server = TestServer::new().await;
    for (name, group) in [
        ("admin", Some("lldap_admin")),
        ("manager", Some("lldap_password_manager")),
        ("reader", Some("lldap_strict_readonly")),
        ("bob", Some("staff")),
    ] {
        server.add_user(name, group).await;
    }
    let staff = server.group_id("staff").await.0;
    let calls = [
        ("create_group", json!({ "name": "sales" })),
        // The same answer for a name that is taken: no way to find out which groups exist.
        ("create_group", json!({ "name": "lldap_admin" })),
        (
            "add_user_to_group",
            json!({ "group_id": staff, "user_id": "reader" }),
        ),
        (
            "add_user_to_group",
            json!({ "group_id": 12345, "user_id": "nobody" }),
        ),
        (
            "add_user_to_group",
            json!({ "group_id": 1, "user_id": "bob" }),
        ),
        (
            "remove_user_from_group",
            json!({ "group_id": staff, "user_id": "bob" }),
        ),
    ];
    // The user allowed the connection to change the directory, but has no right to.
    for name in ["manager", "reader", "bob"] {
        let client = Client::to_write(&server, name).await;
        let result = client.result(V2025, "tools/list", json!({})).await;
        assert_eq!(result["tools"].as_array().unwrap().len(), 9);
        for (tool, arguments) in &calls {
            let error = client.error(tool, arguments.clone()).await;
            assert!(
                error.contains("may not change the directory"),
                "{name} {tool}: {error}"
            );
        }
    }
    let admin = Client::to_write(&server, "admin").await;
    let groups = admin.success("list_groups", json!({})).await;
    assert_eq!(
        group_names(&groups),
        [
            "lldap_admin",
            "lldap_password_manager",
            "lldap_strict_readonly",
            "staff"
        ]
    );
    let group = admin
        .success("get_group", json!({ "group_id": staff }))
        .await;
    assert_eq!(ids(&group["members"]), ["bob"]);
    let group = admin.success("get_group", json!({ "group_id": 1 })).await;
    assert_eq!(ids(&group["members"]), ["admin"]);

    // The rights are those of now: an administrator who is no longer one cannot change anything.
    admin
        .success("create_group", json!({ "name": "sales" }))
        .await;
    let group = server.group_id("lldap_admin").await;
    server
        .handler
        .remove_user_from_group(&UserId::new("admin"), group)
        .await
        .unwrap();
    for (tool, arguments) in &calls {
        let error = admin.error(tool, arguments.clone()).await;
        assert!(error.contains("may not change the directory"), "{error}");
    }
}
