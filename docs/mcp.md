# MCP server

LLDAP can serve the [Model Context Protocol](https://modelcontextprotocol.io) at `/mcp`. An AI
client, such as Claude Code, connects to it on behalf of an LLDAP user and reads users, groups and
the attribute schema. If the user allows it, and is an administrator, it can also create groups and
change their members. It cannot change anything else.

The user logs in with their LLDAP password in the browser and allows the connection. The client never
sees the password: it gets tokens that only work for `/mcp`.

## Set it up

The server is enabled by default, and only needs the public address of LLDAP. In `lldap_config.toml`:

```toml
http_url = "https://ldap.example.com"
```

Or with environment variables:

```sh
LLDAP_HTTP_URL=https://ldap.example.com
# Only needed behind a reverse proxy.
LLDAP_MCP_OPTIONS__TRUSTED_PROXIES='["10.0.0.0/8"]'
```

The value of the last one is `["10.0.0.0/8"]`, the quotes around it are for the shell. In a list under
`environment` in Docker Compose, leave them out:

```yaml
environment:
  - LLDAP_MCP_OPTIONS__TRUSTED_PROXIES=["10.0.0.0/8"]
```

`http_url` must be the address that browsers and clients use. LLDAP puts it in the OAuth metadata and
binds the tokens to it, and doesn't look at the headers of the request for that. If it changes, the
clients have to connect again. Use https, except on `localhost`: most clients refuse anything else.
Include the port if it is not the usual one, as in `https://ldap.example.com:17170`.

To turn the server off, set `enabled = false` under `[mcp_options]`, or
`LLDAP_MCP_OPTIONS__ENABLED=false`.

| Key in `[mcp_options]` | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Serves `/mcp`, `/oauth` and the metadata. When disabled, these addresses return 404. Existing connections are kept, and work again once enabled, until they expire. |
| `client_registrations_per_hour` | `20` | How many clients one IP address (or one /64 network with IPv6) can register in an hour. All together can register 10 times as many. |
| `trusted_proxies` | `[]` | Addresses or networks of the reverse proxies. Only their `X-Forwarded-For` header is believed. Without it, everyone behind the proxy shares one limit. |

The limit is counted in memory, separately for each LLDAP process, and starts over with it.

### Behind a reverse proxy

Nothing special is needed if LLDAP has a host name of its own.

If it is under a path, such as `http_url = "https://example.com/ldap"`, the proxy strips the path as
for the web interface. In addition, the standards place the metadata at the root of the host, so
send these addresses to LLDAP without changing them:

- `/.well-known/oauth-authorization-server/ldap`
- `/.well-known/oauth-protected-resource/ldap/mcp`

If a proxy asks for a login of its own in front of LLDAP, exclude `/mcp`, `/oauth/register`,
`/oauth/token`, `/oauth/revoke` and `/.well-known/oauth-*`: the client calls them without a browser.

## Connect a client

In Claude Code:

```sh
claude mcp add --transport http lldap https://ldap.example.com/mcp
```

Then run `/mcp` in a session, choose `lldap` and authenticate. Other clients need the same address
and nothing else, they find the login by themselves.

The client needs to support OAuth with dynamic client registration and PKCE. It can return to an
https address, or to http on `localhost`, `127.0.0.1` or `[::1]`. The address must be one that the
client registered. Only the port may differ, and only with http on the user's own machine, where
clients take a free port each time.

The user always has to allow the connection, so a request with `prompt=none` gets the error
`interaction_required`.

There are two scopes. `lldap:read` is what a client gets when it asks for nothing. `lldap:write` adds
the tools that change the directory. The server names both to a client that comes without a token,
so most clients ask for both. When a client asks for it, the consent page has a box, not
checked, to allow the changes: without it the connection only reads. A connection never gets more
than it was given, so to add the changes to an existing one, connect the client again.

## What a client can read

The rights are those of the user in the rest of LLDAP, and they are checked on each request:

| Member of | Can read |
| --- | --- |
| `lldap_admin`, `lldap_password_manager`, `lldap_strict_readonly` | All the users and groups, and all the attributes |
| None of them | Their own account and the names of their groups, without the attributes that are not visible to users |

| Tool | Returns |
| --- | --- |
| `get_current_user` | The connected user, and whether they can read the whole directory |
| `list_users` | Users, with a search and a filter by group |
| `get_user` | A user with their groups and attributes, and with photos on request |
| `list_groups` | Groups with the number of members, with a search |
| `get_group` | A group with its attributes and members |
| `get_schema` | The attributes of users and groups |

Lists have `limit` (50 by default, 500 at most) and `offset`. They return `total` and `next_offset`,
which is `null` on the last page. An answer is at most about 100 KB: when the rows don't fit, there
are fewer of them and `truncated` is `true`.

Password hashes, sessions and tokens are never returned.

## What a client can change

Only with the `lldap:write` scope, and only when the user is a member of `lldap_admin`, as in the web
interface. This too is checked on each request. For anyone else the tools answer that the user may
not change the directory.

| Tool | Arguments | Does |
| --- | --- | --- |
| `create_group` | `name` | Creates an empty group and returns it with its id. Refuses a name that exists, whatever the case of the letters. |
| `add_user_to_group` | `group_id`, `user_id` | Makes the user a direct member of the group |
| `remove_user_from_group` | `group_id`, `user_id` | Removes the user from the direct members of the group |

The last two return `changed`, which is `false` when there was nothing to do.

Systems that take their groups from LLDAP see these changes, and may give access by them. The
descriptions of the tools tell the client so.

The groups that give rights in LLDAP itself, `lldap_admin`, `lldap_password_manager` and
`lldap_strict_readonly`, cannot be created or have their members changed through MCP, even by an
administrator. That is stricter than the web interface, on purpose: the client reads names and
attributes that people wrote, and must not be talked into making someone an administrator. All the
other groups are open to it, including the ones that give rights in other systems.

There are no tools to delete or rename a group, or to change users.

## Revoke access

- **The client**: log out in it. Clients that support it revoke their connection.
- **The user**: see the API below. A change of password, including a reset, also ends all the
  connections of that user.
- **An administrator**: change the password of the user, or delete the user. Removing the user from
  the groups above limits their connections at once, without ending them.

Logging out of the web interface doesn't end the connections.

### API for one's own connections

It takes the session of the web interface, as a cookie or as a bearer token. Tokens of MCP clients
don't work here.

- `GET /oauth/connections` returns an array, the latest first:

  ```json
  [
    {
      "id": "4b0f6a3e-6f0c-4c0e-9a53-0f4f1c3f0d55",
      "client_name": "Claude Code",
      "redirect_uri": "http://localhost:33418/callback",
      "scope": "lldap:read lldap:write",
      "creation_date": "2026-01-31T10:00:00Z",
      "last_used_date": "2026-01-31T10:05:00Z"
    }
  ]
  ```

  `client_name` is what the client calls itself, nobody has verified it. `last_used_date` is exact to
  5 minutes, and `null` before the first use.

- `DELETE /oauth/connections/{id}` returns 204, or 404 if the user has no such connection.

## How long things last

| | |
| --- | --- |
| Access token | 1 hour |
| Refresh token | 30 days, and each refresh gives a new one. So a connection ends 30 days after its last refresh. |
| Replaced refresh token | Gives another new pair for 1 hour, so that several windows of a client that share it all keep working. After that it is refused, and the log has a warning. The connection stays, so a window that was idle for long doesn't disconnect the others. If you suspect a stolen token, revoke the connection. |
| Authorization code | 10 minutes, once. A second use revokes the connection. |
| Registered client | 7 days if nobody connects it, 90 days after the last refresh otherwise |

Expired rows are deleted every hour. The database only has hashes of codes and tokens.

## Log

Each call of a tool is logged at the `info` level with the user, the client, the tool, the names of
the arguments (not the values), the outcome and the duration. So is each refused request, with the
kind of error. Each change is logged too, with the id of the group and of the member. Tokens, request bodies and the texts of protocol errors, which can quote the request,
are not logged.

## Add a tool

The tools are in [`server/src/mcp/tools.rs`](../server/src/mcp/tools.rs):

1. Add a variant to `Tool` and to `Tool::ALL`. The compiler then points to the places to fill: name,
   title, description, scope, arguments and the call.
2. Describe the arguments in a struct with `deny_unknown_fields`. The comments of the fields become
   their descriptions for the client, and the defaults are part of the schema.
3. Get the data through `Directory`, which checks the rights. For a new kind of data, add a method
   that goes through `AccessControlledBackendHandler`, and not through `unsafe_get_handler`. A
   method that writes takes its handler from `admin()`.
4. List the returned fields one by one, instead of serializing a whole type. Use `paginate` for
   lists and `single` for the rest, they limit the size.
5. Return `ToolError::Invalid` for what the caller can correct, with a text that says how.
6. Add tests to [`server/src/mcp/tests.rs`](../server/src/mcp/tests.rs), also for a user without
   rights.

A tool that changes the directory has the scope `Scope::Write`, so that the users have to allow it
and the connections that only read don't get it. Say in its description that it changes the
directory, and what that does outside of LLDAP.

The tests use SQLite. To run them on another database server, where each test makes a database:

```sh
LLDAP_TEST_DATABASE_URL=postgres://user:password@localhost/ cargo test -p lldap --bins -- oauth:: mcp::
```
