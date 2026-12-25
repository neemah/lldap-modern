//! The tools. Each one only returns the fields listed here, so a new column in the database stays
//! private until someone adds it.

use super::{
    directory::{Directory, ToolError, ToolResult},
    response::{NoArguments, Page, WITHOUT_ATTRIBUTES, default_limit, paginate, single},
};
use crate::oauth::protocol::Scope;
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::NaiveDateTime;
use lldap_domain::{
    schema::{AttributeList, AttributeSchema},
    types::{
        Attribute, AttributeType, AttributeValue, Cardinality, GroupDetails, GroupId, JpegPhoto,
        User, UserAndGroups, UserId,
    },
};
use lldap_domain_handlers::handler::BackendHandler;
use rmcp::{
    handler::server::common::schema_for_input,
    model::{ContentBlock, JsonObject, Tool as ToolDefinition, ToolAnnotations},
};
use schemars::JsonSchema;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use std::sync::Arc;

const MAX_PHOTOS_SIZE: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    GetCurrentUser,
    ListUsers,
    GetUser,
    ListGroups,
    GetGroup,
    GetSchema,
    CreateGroup,
    AddUserToGroup,
    RemoveUserFromGroup,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListUsersArguments {
    /// Only users with this text in the id, email, display name, first name or last name. The case
    /// doesn't matter.
    search: Option<String>,
    /// Only direct members of the group with this id. Cannot be combined with group_name.
    group_id: Option<i32>,
    /// Only direct members of the group with exactly this name. Cannot be combined with group_id.
    group_name: Option<String>,
    /// Add the custom attributes of each user, without photos.
    #[serde(default)]
    include_attributes: bool,
    /// How many users to return at most.
    #[serde(default = "default_limit")]
    #[schemars(range(min = 1, max = 500))]
    limit: u32,
    /// How many users to skip, use next_offset from the previous answer.
    #[serde(default)]
    offset: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GetUserArguments {
    /// The id of the user, which is also their login.
    user_id: String,
    /// Add the custom attributes.
    #[serde(default = "enabled")]
    include_attributes: bool,
    /// Add the photos, such as the avatar, as images.
    #[serde(default)]
    include_photos: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListGroupsArguments {
    /// Only groups with this text in the name. The case doesn't matter.
    search: Option<String>,
    /// Add the custom attributes of each group, without photos.
    #[serde(default)]
    include_attributes: bool,
    /// How many groups to return at most.
    #[serde(default = "default_limit")]
    #[schemars(range(min = 1, max = 500))]
    limit: u32,
    /// How many groups to skip, use next_offset from the previous answer.
    #[serde(default)]
    offset: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GetGroupArguments {
    /// The id of the group, from list_groups.
    group_id: i32,
    /// Add the custom attributes of the group, without photos.
    #[serde(default = "enabled")]
    include_attributes: bool,
    /// How many members to return at most.
    #[serde(default = "default_limit")]
    #[schemars(range(min = 1, max = 500))]
    limit: u32,
    /// How many members to skip, use next_offset from the previous answer.
    #[serde(default)]
    offset: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateGroupArguments {
    /// The name of the new group, exactly as it should be, for example `Function\SalesOperations`.
    /// Names that differ only by the case of the letters are the same name.
    name: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MembershipArguments {
    /// The id of the group, from list_groups or create_group.
    group_id: i32,
    /// The id of the user, which is also their login.
    user_id: String,
}

const USER_TOO_LARGE: &str =
    "The user is too large for an answer, even without the custom attributes.";

fn enabled() -> bool {
    true
}

impl Tool {
    pub const ALL: &[Tool] = &[
        Tool::GetCurrentUser,
        Tool::ListUsers,
        Tool::GetUser,
        Tool::ListGroups,
        Tool::GetGroup,
        Tool::GetSchema,
        Tool::CreateGroup,
        Tool::AddUserToGroup,
        Tool::RemoveUserFromGroup,
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|tool| tool.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Tool::GetCurrentUser => "get_current_user",
            Tool::ListUsers => "list_users",
            Tool::GetUser => "get_user",
            Tool::ListGroups => "list_groups",
            Tool::GetGroup => "get_group",
            Tool::GetSchema => "get_schema",
            Tool::CreateGroup => "create_group",
            Tool::AddUserToGroup => "add_user_to_group",
            Tool::RemoveUserFromGroup => "remove_user_from_group",
        }
    }

    /// What the user must have allowed to use this tool. One that changes the directory needs
    /// `Scope::Write`.
    pub fn scope(self) -> Scope {
        match self {
            Tool::GetCurrentUser
            | Tool::ListUsers
            | Tool::GetUser
            | Tool::ListGroups
            | Tool::GetGroup
            | Tool::GetSchema => Scope::Read,
            Tool::CreateGroup | Tool::AddUserToGroup | Tool::RemoveUserFromGroup => Scope::Write,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Tool::GetCurrentUser => "Get the connected user",
            Tool::ListUsers => "List users",
            Tool::GetUser => "Get a user",
            Tool::ListGroups => "List groups",
            Tool::GetGroup => "Get a group and its members",
            Tool::GetSchema => "Get the attribute schema",
            Tool::CreateGroup => "Create a group",
            Tool::AddUserToGroup => "Add a user to a group",
            Tool::RemoveUserFromGroup => "Remove a user from a group",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Tool::GetCurrentUser => {
                "The user on whose behalf this connection works: their account, groups, and whether they may read the whole directory or only their own account."
            }
            Tool::ListUsers => {
                "Find users, ordered by id, with their groups. Filter by text and by group. total is the number of matches. If next_offset is not null, there are more: call again with it as offset."
            }
            Tool::GetUser => "One user by id, with their groups and custom attributes.",
            Tool::ListGroups => {
                "Find groups, ordered by name, with the number of members. total is the number of matches. If next_offset is not null, there are more: call again with it as offset."
            }
            Tool::GetGroup => {
                "One group by id, with its custom attributes and its members ordered by id. total is the number of members. If next_offset is not null, there are more: call again with it as offset."
            }
            Tool::GetSchema => {
                "The attributes that users and groups can have, with their types, and the additional LDAP object classes."
            }
            Tool::CreateGroup => {
                "Changes the directory: creates an empty group and returns it with its id. Other systems take their groups from this directory and can give access by the name of a group, so create one only when the user asked for it, with the name they gave. Fails if a group with this name exists, whatever the case of the letters. Only for members of lldap_admin, and not for the names that give rights in LLDAP itself (lldap_admin, lldap_password_manager, lldap_strict_readonly)."
            }
            Tool::AddUserToGroup => {
                "Changes the directory: makes a user a direct member of a group. Other systems take the members of groups from this directory, so this can give the user access there: check the group and the user with get_group and get_user first, and do it only when the user asked for it. changed is false if they were already a member. Only for members of lldap_admin, and not for the groups that give rights in LLDAP itself (lldap_admin, lldap_password_manager, lldap_strict_readonly)."
            }
            Tool::RemoveUserFromGroup => {
                "Changes the directory: removes a user from the direct members of a group. Other systems take the members of groups from this directory, so the user can lose access there: do it only when the user asked for it. changed is false if they were not a member. Only for members of lldap_admin, and not for the groups that give rights in LLDAP itself (lldap_admin, lldap_password_manager, lldap_strict_readonly)."
            }
        }
    }

    fn input_schema(self) -> Arc<JsonObject> {
        match self {
            Tool::GetCurrentUser | Tool::GetSchema => schema_for_input::<NoArguments>(),
            Tool::ListUsers => schema_for_input::<ListUsersArguments>(),
            Tool::GetUser => schema_for_input::<GetUserArguments>(),
            Tool::ListGroups => schema_for_input::<ListGroupsArguments>(),
            Tool::GetGroup => schema_for_input::<GetGroupArguments>(),
            Tool::CreateGroup => schema_for_input::<CreateGroupArguments>(),
            Tool::AddUserToGroup | Tool::RemoveUserFromGroup => {
                schema_for_input::<MembershipArguments>()
            }
        }
        .expect("the arguments are a struct, so the schema is an object")
    }

    pub fn definition(self) -> ToolDefinition {
        let annotations = ToolAnnotations::with_title(self.title()).open_world(false);
        let annotations = match self {
            Tool::CreateGroup => annotations
                .read_only(false)
                .destructive(false)
                .idempotent(false),
            Tool::AddUserToGroup => annotations
                .read_only(false)
                .destructive(false)
                .idempotent(true),
            // It takes away what the membership gave.
            Tool::RemoveUserFromGroup => annotations
                .read_only(false)
                .destructive(true)
                .idempotent(true),
            _ => annotations.read_only(true),
        };
        ToolDefinition::new(self.name(), self.description(), self.input_schema())
            .with_title(self.title())
            .with_annotations(annotations)
    }

    /// The names of the arguments, for the log. Unknown ones are left out, they can be anything.
    pub fn known_arguments(self, arguments: &JsonObject) -> Vec<String> {
        let schema = self.input_schema();
        let properties = schema.get("properties").and_then(Value::as_object);
        arguments
            .keys()
            .filter(|name| properties.is_some_and(|p| p.contains_key(*name)))
            .cloned()
            .collect()
    }

    pub async fn call<Backend: BackendHandler>(
        self,
        directory: &Directory<Backend>,
        arguments: JsonObject,
    ) -> ToolResult<Vec<ContentBlock>> {
        let result = match self {
            Tool::GetCurrentUser => {
                parse::<NoArguments>(arguments)?;
                get_current_user(directory).await?
            }
            Tool::ListUsers => list_users(directory, parse(arguments)?).await?,
            Tool::GetUser => return get_user(directory, parse(arguments)?).await,
            Tool::ListGroups => list_groups(directory, parse(arguments)?).await?,
            Tool::GetGroup => get_group(directory, parse(arguments)?).await?,
            Tool::GetSchema => {
                parse::<NoArguments>(arguments)?;
                get_schema(directory).await?
            }
            Tool::CreateGroup => create_group(directory, parse(arguments)?).await?,
            Tool::AddUserToGroup => set_membership(directory, parse(arguments)?, true).await?,
            Tool::RemoveUserFromGroup => {
                set_membership(directory, parse(arguments)?, false).await?
            }
        };
        Ok(vec![ContentBlock::text(result.to_string())])
    }
}

fn parse<T: DeserializeOwned>(arguments: JsonObject) -> ToolResult<T> {
    serde_json::from_value(Value::Object(arguments))
        .map_err(|e| ToolError::Invalid(format!("Invalid arguments: {e}.")))
}

fn date(value: NaiveDateTime) -> Value {
    json!(
        value
            .and_utc()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    )
}

fn cardinality<T: Clone>(value: &Cardinality<T>, render: impl Fn(&T) -> Value) -> Value {
    match value {
        Cardinality::Singleton(value) => render(value),
        Cardinality::Unbounded(values) => values.iter().map(render).collect(),
    }
}

fn photos(attribute: &Attribute) -> Option<Vec<JpegPhoto>> {
    match &attribute.value {
        AttributeValue::JpegPhoto(photos) => Some(photos.clone().into_vec()),
        _ => None,
    }
}

/// The attributes that the user may see.
fn visible<'a>(
    attributes: &'a [Attribute],
    schema: &'a AttributeList,
) -> impl Iterator<Item = &'a Attribute> {
    attributes
        .iter()
        .filter(|a| schema.get_attribute_schema(&a.name).is_some())
}

fn render_attributes(attributes: &[Attribute], schema: &AttributeList) -> Value {
    visible(attributes, schema)
        .filter_map(|attribute| {
            let value = match &attribute.value {
                AttributeValue::String(value) => cardinality(value, |v| json!(v)),
                AttributeValue::Integer(value) => cardinality(value, |v| json!(v)),
                AttributeValue::DateTime(value) => cardinality(value, |v| date(*v)),
                AttributeValue::JpegPhoto(_) => return None,
            };
            Some((attribute.name.to_string(), value))
        })
        .collect::<Map<_, _>>()
        .into()
}

fn text_attribute<'a>(user: &'a User, schema: &'a AttributeList, name: &str) -> Option<&'a str> {
    visible(&user.attributes, schema)
        .find(|a| a.name.as_str() == name)
        .and_then(|a| a.value.as_str())
}

fn render_group_references(groups: &[GroupDetails]) -> Value {
    groups
        .iter()
        .map(|g| json!({ "id": g.group_id.0, "name": g.display_name.as_str() }))
        .collect()
}

fn summarize_user(user: &User, schema: &AttributeList) -> Map<String, Value> {
    let fields = json!({
        "id": user.user_id.as_str(),
        "email": user.email.as_str(),
        "display_name": user.display_name,
        "first_name": text_attribute(user, schema, "first_name"),
        "last_name": text_attribute(user, schema, "last_name"),
    });
    match fields {
        Value::Object(fields) => fields,
        _ => unreachable!(),
    }
}

fn render_user(
    user: &User,
    groups: &[GroupDetails],
    schema: &AttributeList,
    include_attributes: bool,
) -> Map<String, Value> {
    let mut result = summarize_user(user, schema);
    result.insert("uuid".into(), json!(user.uuid.as_str()));
    result.insert("creation_date".into(), date(user.creation_date));
    result.insert("modified_date".into(), date(user.modified_date));
    result.insert(
        "password_modified_date".into(),
        date(user.password_modified_date),
    );
    result.insert("groups".into(), render_group_references(groups));
    let photos: Vec<_> = visible(&user.attributes, schema)
        .filter(|a| photos(a).is_some_and(|p| !p.is_empty()))
        .map(|a| a.name.as_str())
        .collect();
    result.insert("photos".into(), json!(photos));
    if include_attributes {
        result.insert(
            "attributes".into(),
            render_attributes(&user.attributes, schema),
        );
    }
    result
}

fn stub(id: Value) -> Value {
    json!({ "id": id, "omitted": "This entry is too large for a list." })
}

async fn get_current_user<Backend: BackendHandler>(
    directory: &Directory<Backend>,
) -> ToolResult<Value> {
    let schema = directory.schema().await?;
    let (user, groups) = directory.user_details(directory.user()).await?;
    let mut result = render_user(&user, &groups, &schema.get_schema().user_attributes, false);
    result.insert(
        "can_read_whole_directory".into(),
        json!(directory.can_read_all()),
    );
    single(result.into(), USER_TOO_LARGE)
}

fn matches(search: &str, fields: &[Option<&str>]) -> bool {
    fields
        .iter()
        .flatten()
        .any(|field| field.to_lowercase().contains(search))
}

async fn list_users<Backend: BackendHandler>(
    directory: &Directory<Backend>,
    arguments: ListUsersArguments,
) -> ToolResult<Value> {
    let page = Page::new(arguments.offset, arguments.limit)?;
    let group = match (arguments.group_id, arguments.group_name) {
        (Some(_), Some(_)) => {
            return Err(ToolError::Invalid(
                "Use either group_id or group_name, not both.".to_owned(),
            ));
        }
        // An unknown group would otherwise look like an empty one.
        (Some(id), None) => Some(directory.group_details(GroupId(id)).await?.group_id),
        (None, Some(name)) => Some(directory.find_group(&name).await?),
        (None, None) => None,
    };
    let schema = directory.schema().await?;
    let schema = &schema.get_schema().user_attributes;
    let mut users = directory.users(group, true).await?;
    if let Some(search) = arguments.search.map(|s| s.trim().to_lowercase()) {
        users.retain(|UserAndGroups { user, .. }| {
            matches(
                &search,
                &[
                    Some(user.user_id.as_str()),
                    Some(user.email.as_str()),
                    user.display_name.as_deref(),
                    text_attribute(user, schema, "first_name"),
                    text_attribute(user, schema, "last_name"),
                ],
            )
        });
    }
    paginate(
        Map::new(),
        "users",
        &users,
        page,
        |UserAndGroups { user, groups }| {
            let mut row = summarize_user(user, schema);
            row.insert(
                "groups".into(),
                render_group_references(groups.as_deref().unwrap_or_default()),
            );
            if arguments.include_attributes {
                row.insert(
                    "attributes".into(),
                    render_attributes(&user.attributes, schema),
                );
            }
            row.into()
        },
        |user| stub(json!(user.user.user_id.as_str())),
    )
}

async fn get_user<Backend: BackendHandler>(
    directory: &Directory<Backend>,
    arguments: GetUserArguments,
) -> ToolResult<Vec<ContentBlock>> {
    let schema = directory.schema().await?;
    let schema = &schema.get_schema().user_attributes;
    let (user, groups) = directory
        .user_details(&UserId::new(&arguments.user_id))
        .await?;
    let result = single(
        render_user(&user, &groups, schema, arguments.include_attributes).into(),
        if arguments.include_attributes {
            WITHOUT_ATTRIBUTES
        } else {
            USER_TOO_LARGE
        },
    )?;
    let mut content = vec![ContentBlock::text(result.to_string())];
    if arguments.include_photos {
        let images: Vec<_> = visible(&user.attributes, schema)
            .filter_map(photos)
            .flatten()
            .map(|photo| STANDARD.encode(photo.into_bytes()))
            .filter(|image| !image.is_empty())
            .collect();
        if images.iter().map(String::len).sum::<usize>() > MAX_PHOTOS_SIZE {
            return Err(ToolError::Invalid(
                "The photos are too large for an answer. Set include_photos to false.".to_owned(),
            ));
        }
        content.extend(
            images
                .into_iter()
                .map(|image| ContentBlock::image(image, "image/jpeg")),
        );
    }
    Ok(content)
}

fn render_group(
    group: &GroupDetails,
    schema: &AttributeList,
    include_attributes: bool,
) -> Map<String, Value> {
    let mut result = Map::new();
    result.insert("id".into(), json!(group.group_id.0));
    result.insert("name".into(), json!(group.display_name.as_str()));
    result.insert("uuid".into(), json!(group.uuid.as_str()));
    result.insert("creation_date".into(), date(group.creation_date));
    result.insert("modified_date".into(), date(group.modified_date));
    if include_attributes {
        result.insert(
            "attributes".into(),
            render_attributes(&group.attributes, schema),
        );
    }
    result
}

async fn list_groups<Backend: BackendHandler>(
    directory: &Directory<Backend>,
    arguments: ListGroupsArguments,
) -> ToolResult<Value> {
    let page = Page::new(arguments.offset, arguments.limit)?;
    let mut groups = directory.groups().await?;
    if let Some(search) = arguments.search.map(|s| s.trim().to_lowercase()) {
        groups.retain(|(group, _)| matches(&search, &[Some(group.display_name.as_str())]));
    }
    let schema = directory.schema().await?;
    let schema = &schema.get_schema().group_attributes;
    paginate(
        Map::new(),
        "groups",
        &groups,
        page,
        |(group, member_count)| {
            let mut row = render_group(group, schema, arguments.include_attributes);
            row.insert("member_count".into(), json!(member_count));
            row.into()
        },
        |(group, _)| stub(json!(group.group_id.0)),
    )
}

async fn get_group<Backend: BackendHandler>(
    directory: &Directory<Backend>,
    arguments: GetGroupArguments,
) -> ToolResult<Value> {
    let page = Page::new(arguments.offset, arguments.limit)?;
    let group = directory.group_details(GroupId(arguments.group_id)).await?;
    let members = directory.users(Some(group.group_id), false).await?;
    let schema = directory.schema().await?;
    let schema = schema.get_schema();
    let mut header = Map::new();
    header.insert(
        "group".into(),
        render_group(
            &group,
            &schema.group_attributes,
            arguments.include_attributes,
        )
        .into(),
    );
    paginate(
        header,
        "members",
        &members,
        page,
        |member| summarize_user(&member.user, &schema.user_attributes).into(),
        |member| stub(json!(member.user.user_id.as_str())),
    )
}

fn render_schema(attributes: &AttributeList) -> Value {
    attributes
        .attributes
        .iter()
        .map(
            |AttributeSchema {
                 name,
                 attribute_type,
                 is_list,
                 is_visible,
                 is_editable,
                 is_hardcoded,
                 is_readonly,
             }| {
                json!({
                    "name": name.as_str(),
                    "type": match attribute_type {
                        AttributeType::String => "string",
                        AttributeType::Integer => "integer",
                        AttributeType::JpegPhoto => "jpeg_photo",
                        AttributeType::DateTime => "date_time",
                    },
                    "is_list": is_list,
                    "is_visible": is_visible,
                    "is_editable": is_editable,
                    "is_hardcoded": is_hardcoded,
                    "is_readonly": is_readonly,
                })
            },
        )
        .collect()
}

async fn get_schema<Backend: BackendHandler>(directory: &Directory<Backend>) -> ToolResult<Value> {
    let schema = directory.schema().await?;
    let schema = schema.get_schema();
    let classes = |classes: &[lldap_domain::types::LdapObjectClass]| -> Value {
        classes.iter().map(|c| json!(c.as_str())).collect()
    };
    let result = json!({
        "user_attributes": render_schema(&schema.user_attributes),
        "group_attributes": render_schema(&schema.group_attributes),
        "extra_user_object_classes": classes(&schema.extra_user_object_classes),
        "extra_group_object_classes": classes(&schema.extra_group_object_classes),
    });
    single(result, "The schema is too large for an answer.")
}

async fn create_group<Backend: BackendHandler>(
    directory: &Directory<Backend>,
    arguments: CreateGroupArguments,
) -> ToolResult<Value> {
    let group = directory.create_group(&arguments.name).await?;
    let schema = directory.schema().await?;
    let mut result = render_group(&group, &schema.get_schema().group_attributes, false);
    result.insert("member_count".into(), json!(0));
    Ok(result.into())
}

async fn set_membership<Backend: BackendHandler>(
    directory: &Directory<Backend>,
    arguments: MembershipArguments,
    member: bool,
) -> ToolResult<Value> {
    let user_id = UserId::new(&arguments.user_id);
    let (group, changed) = directory
        .set_membership(GroupId(arguments.group_id), &user_id, member)
        .await?;
    Ok(json!({
        "group": { "id": group.group_id.0, "name": group.display_name.as_str() },
        "user_id": user_id.as_str(),
        "is_member": member,
        "changed": changed,
    }))
}
