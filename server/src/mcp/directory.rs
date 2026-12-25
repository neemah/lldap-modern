//! Access to the directory with the rights of a user, the same as in the GraphQL API.

use crate::oauth::protocol::is_invisible;
use lldap_access_control::{
    AccessControlledBackendHandler, AdminBackendHandler, ReadonlyBackendHandler,
    UserReadableBackendHandler,
};
use lldap_auth::access_control::ValidationResults;
use lldap_domain::{
    public_schema::PublicSchema,
    requests::CreateGroupRequest,
    types::{GroupDetails, GroupId, GroupName, User, UserAndGroups, UserId},
};
use lldap_domain_handlers::handler::{
    BackendHandler, GroupRequestFilter, ReadSchemaBackendHandler, UserRequestFilter,
};
use lldap_domain_model::error::DomainError;
use tracing::info;

/// Their members may read or change the whole directory, see `get_permissions_from_groups`.
const SYSTEM_GROUPS: [&str; 3] = [
    "lldap_admin",
    "lldap_password_manager",
    "lldap_strict_readonly",
];
/// The size of the column.
const MAX_GROUP_NAME_LENGTH: usize = 255;

#[derive(Debug)]
pub enum ToolError {
    /// The caller can correct the call.
    Invalid(String),
    Forbidden(&'static str),
    Internal(String),
}

pub type ToolResult<T> = Result<T, ToolError>;

impl From<DomainError> for ToolError {
    fn from(e: DomainError) -> Self {
        Self::Internal(e.to_string())
    }
}

/// `EntityNotFound` is the only database error that the caller can do something about.
fn not_found(message: String) -> impl FnOnce(DomainError) -> ToolError {
    move |e| match e {
        DomainError::EntityNotFound(_) => ToolError::Invalid(message),
        e => e.into(),
    }
}

/// The only methods that write are the ones for groups below, and they need an administrator.
#[derive(Clone)]
pub struct Directory<Backend> {
    handler: AccessControlledBackendHandler<Backend>,
    credentials: ValidationResults,
}

impl<Backend> Directory<Backend> {
    pub fn user(&self) -> &UserId {
        &self.credentials.user
    }

    pub fn can_read_all(&self) -> bool {
        self.credentials.can_read_all()
    }
}

impl<Backend: BackendHandler> Directory<Backend> {
    pub fn new(
        handler: AccessControlledBackendHandler<Backend>,
        credentials: ValidationResults,
    ) -> Self {
        Self {
            handler,
            credentials,
        }
    }

    fn reader(&self) -> ToolResult<&(impl ReadonlyBackendHandler + use<Backend>)> {
        self.handler
            .get_readonly_handler(&self.credentials)
            .ok_or(ToolError::Forbidden(
                "The connected user may only read their own account. The whole directory is for members of lldap_admin, lldap_password_manager and lldap_strict_readonly.",
            ))
    }

    /// Without the attributes that the user may not see.
    pub async fn schema(&self) -> ToolResult<PublicSchema> {
        Ok(self
            .handler
            .get_user_restricted_lister_handler(&self.credentials)
            .get_schema()
            .await?
            .into())
    }

    pub async fn user_details(&self, user_id: &UserId) -> ToolResult<(User, Vec<GroupDetails>)> {
        // Checked first: the answer must not tell whether another user exists.
        let handler = self
            .handler
            .get_readable_handler(&self.credentials, user_id)
            .ok_or(ToolError::Forbidden(
                "The connected user may only read their own account.",
            ))?;
        let message = || format!("There is no user with the id {:?}.", user_id.as_str());
        let user = handler
            .get_user_details(user_id)
            .await
            .map_err(not_found(message()))?;
        let mut groups: Vec<_> = handler
            .get_user_groups(user_id)
            .await
            .map_err(not_found(message()))?
            .into_iter()
            .collect();
        sort_groups(&mut groups);
        Ok((user, groups))
    }

    /// Ordered by id.
    pub async fn users(
        &self,
        member_of: Option<GroupId>,
        get_groups: bool,
    ) -> ToolResult<Vec<UserAndGroups>> {
        let mut users = self
            .reader()?
            .list_users(member_of.map(UserRequestFilter::MemberOfId), get_groups)
            .await?;
        users.sort_by(|a, b| a.user.user_id.cmp(&b.user.user_id));
        for groups in users.iter_mut().filter_map(|user| user.groups.as_mut()) {
            sort_groups(groups);
        }
        Ok(users)
    }

    /// Ordered by name, with the number of members.
    pub async fn groups(&self) -> ToolResult<Vec<(GroupDetails, usize)>> {
        let mut groups: Vec<_> = self
            .reader()?
            .list_groups(None)
            .await?
            .into_iter()
            .map(|group| {
                let details = GroupDetails {
                    group_id: group.id,
                    display_name: group.display_name,
                    creation_date: group.creation_date,
                    uuid: group.uuid,
                    attributes: group.attributes,
                    modified_date: group.modified_date,
                };
                (details, group.users.len())
            })
            .collect();
        groups.sort_by(|(a, _), (b, _)| group_order(a).cmp(&group_order(b)));
        Ok(groups)
    }

    pub async fn group_details(&self, group_id: GroupId) -> ToolResult<GroupDetails> {
        self.reader()?
            .get_group_details(group_id)
            .await
            .map_err(not_found(format!(
                "There is no group with the id {}. Use list_groups to find it.",
                group_id.0
            )))
    }

    /// As in the GraphQL API, only administrators change the directory.
    fn admin(&self) -> ToolResult<&(impl AdminBackendHandler + use<Backend>)> {
        self.handler
            .get_admin_handler(&self.credentials)
            .ok_or(ToolError::Forbidden(
                "The connected user may not change the directory. Only members of lldap_admin may.",
            ))
    }

    async fn group_named(
        handler: &impl AdminBackendHandler,
        name: &str,
    ) -> ToolResult<Option<(GroupId, GroupName)>> {
        let filter = GroupRequestFilter::DisplayName(GroupName::from(name));
        Ok(handler
            .list_groups(Some(filter))
            .await?
            .into_iter()
            .next()
            .map(|group| (group.id, group.display_name)))
    }

    /// Creates an empty group. The names differ by more than the case of the letters.
    pub async fn create_group(&self, name: &str) -> ToolResult<GroupDetails> {
        let handler = self.admin()?;
        if name.trim() != name || name.is_empty() {
            return Err(ToolError::Invalid(
                "The name must not be empty, or start or end with a space.".to_owned(),
            ));
        }
        if name.len() > MAX_GROUP_NAME_LENGTH || name.chars().any(is_invisible) {
            return Err(ToolError::Invalid(format!(
                "The name must be at most {MAX_GROUP_NAME_LENGTH} bytes long, without control or invisible characters."
            )));
        }
        let exists = |(id, existing): (GroupId, GroupName)| {
            ToolError::Invalid(format!(
                "There is already a group with the name {:?}, its id is {}. Nothing was created.",
                existing.as_str(),
                id.0
            ))
        };
        if let Some(group) = Self::group_named(handler, name).await? {
            return Err(exists(group));
        }
        if is_system_group(&GroupName::from(name)) {
            return Err(ToolError::Forbidden(SYSTEM_GROUP));
        }
        let request = CreateGroupRequest {
            display_name: GroupName::from(name),
            attributes: Vec::new(),
        };
        let group_id = match handler.create_group(request).await {
            Ok(group_id) => group_id,
            // Someone else may have created it in the meantime.
            Err(e) => match Self::group_named(handler, name).await? {
                Some(group) => return Err(exists(group)),
                None => return Err(e.into()),
            },
        };
        info!(user = %self.user(), group_id = group_id.0, "Group created through MCP");
        Ok(handler.get_group_details(group_id).await?)
    }

    /// Makes the user a member of the group, or not a member. Returns the group, and whether that
    /// changed anything.
    pub async fn set_membership(
        &self,
        group_id: GroupId,
        user_id: &UserId,
        member: bool,
    ) -> ToolResult<(GroupDetails, bool)> {
        let handler = self.admin()?;
        let group = handler
            .get_group_details(group_id)
            .await
            .map_err(not_found(format!(
                "There is no group with the id {}. Use list_groups to find it.",
                group_id.0
            )))?;
        // Stricter than the GraphQL API: an administrator can do this in the web interface, but a
        // client that reads what people wrote in the directory must not hand out its rights.
        if is_system_group(&group.display_name) {
            return Err(ToolError::Forbidden(SYSTEM_GROUP));
        }
        handler
            .get_user_details(user_id)
            .await
            .map_err(not_found(format!(
                "There is no user with the id {:?}. Use list_users to find them.",
                user_id.as_str()
            )))?;
        let is_member = handler
            .get_user_groups(user_id)
            .await?
            .iter()
            .any(|g| g.group_id == group_id);
        if is_member == member {
            return Ok((group, false));
        }
        if member {
            handler.add_user_to_group(user_id, group_id).await?;
        } else {
            handler.remove_user_from_group(user_id, group_id).await?;
        }
        info!(
            user = %self.user(),
            group_id = group_id.0,
            member = %user_id,
            added = member,
            "Group membership changed through MCP"
        );
        Ok((group, true))
    }

    pub async fn find_group(&self, name: &str) -> ToolResult<GroupId> {
        let filter = GroupRequestFilter::DisplayName(GroupName::from(name));
        self.reader()?
            .list_groups(Some(filter))
            .await?
            .first()
            .map(|group| group.id)
            .ok_or_else(|| {
                ToolError::Invalid(format!(
                    "There is no group with the name {name:?}. Use list_groups to find it."
                ))
            })
    }
}

const SYSTEM_GROUP: &str = "lldap_admin, lldap_password_manager and lldap_strict_readonly give rights in LLDAP itself. They cannot be created or have their members changed through this connection: an administrator does that in the web interface of LLDAP.";

fn is_system_group(name: &GroupName) -> bool {
    SYSTEM_GROUPS
        .iter()
        .any(|system| *name == GroupName::from(*system))
}

fn group_order(group: &GroupDetails) -> (&GroupName, GroupId) {
    (&group.display_name, group.group_id)
}

fn sort_groups(groups: &mut [GroupDetails]) {
    groups.sort_by(|a, b| group_order(a).cmp(&group_order(b)));
}
