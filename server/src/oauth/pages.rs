//! The pages of the authorization flow. They are separate from the web interface: each one is a
//! single response with nothing to load, which allows for a strict content security policy.

use super::protocol::random_string;
use actix_web::{
    HttpResponse, HttpResponseBuilder,
    http::{StatusCode, header},
};

const STYLE: &str = "
:root { color-scheme: light dark; --bg: #f3f4f6; --card: #fff; --text: #1f2937; --muted: #5b6472; --line: #c6ccd5; --accent: #1d5fd0; --error: #b42318; }
@media (prefers-color-scheme: dark) { :root { --bg: #14171c; --card: #1f242c; --text: #e6e9ee; --muted: #a3acb9; --line: #454e5c; --accent: #2f6fdf; --error: #ff8a80; } }
* { box-sizing: border-box; }
body { margin: 0; padding: 48px 16px; background: var(--bg); color: var(--text); font: 16px/1.5 system-ui, sans-serif; }
main { max-width: 440px; margin: 0 auto; padding: 32px; background: var(--card); border-radius: 12px; }
h1 { margin: 0 0 16px; font-size: 22px; line-height: 1.3; overflow-wrap: anywhere; }
p { margin: 0 0 16px; overflow-wrap: anywhere; }
a { color: inherit; }
.muted { color: var(--muted); font-size: 14px; }
.error { color: var(--error); }
label { display: block; margin-bottom: 4px; font-size: 14px; font-weight: 600; }
input { width: 100%; margin-bottom: 16px; padding: 10px; font: inherit; color: inherit; background: transparent; border: 1px solid var(--line); border-radius: 8px; }
.actions { display: flex; gap: 12px; margin: 8px 0 16px; }
button { flex: 1; padding: 12px; font: inherit; font-weight: 600; color: inherit; background: transparent; border: 1px solid var(--line); border-radius: 8px; cursor: pointer; }
button.primary { color: #fff; background: var(--accent); border-color: var(--accent); }
button:disabled { opacity: 0.6; cursor: default; }
.check { display: flex; gap: 8px; align-items: flex-start; font-weight: 400; margin-bottom: 16px; }
.check input { width: auto; margin: 5px 0 0; }
";

/// A second click on a button would send the form twice. The buttons are disabled after the event,
/// since a button disabled before it doesn't send its value.
const SUBMIT_ONCE_SCRIPT: &str = "
const form = document.querySelector('form');
let sent = false;
form.addEventListener('submit', (event) => {
  if (sent) { event.preventDefault(); return; }
  sent = true;
  setTimeout(() => form.querySelectorAll('button').forEach((button) => { button.disabled = true; }), 0);
});
window.addEventListener('pageshow', (event) => {
  if (!event.persisted) return;
  sent = false;
  form.querySelectorAll('button').forEach((button) => { button.disabled = false; });
});
";

fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

struct Page<'a> {
    status: StatusCode,
    title: &'a str,
    head: &'a str,
    body: &'a str,
    script: Option<&'a str>,
}

impl Page<'_> {
    fn render(self) -> HttpResponse {
        let nonce = random_string();
        let script = self
            .script
            .map(|script| format!("<script nonce=\"{nonce}\">{script}</script>"))
            .unwrap_or_default();
        // There is no form-action: browsers also apply it to the redirect after the form, which
        // goes to the client and may continue from there.
        let policy = format!(
            "default-src 'none'; style-src 'nonce-{nonce}'; {}base-uri 'none'; frame-ancestors 'none'",
            if self.script.is_some() {
                format!("script-src 'nonce-{nonce}'; ")
            } else {
                String::new()
            }
        );
        HttpResponseBuilder::new(self.status)
            .insert_header((header::CONTENT_TYPE, "text/html; charset=utf-8"))
            .insert_header((header::CONTENT_SECURITY_POLICY, policy))
            .insert_header((header::X_FRAME_OPTIONS, "DENY"))
            .insert_header((header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
            .insert_header((header::REFERRER_POLICY, "same-origin"))
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .body(format!(
                "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{} | LLDAP</title>\n{}<style nonce=\"{nonce}\">{STYLE}</style>\n</head>\n<body>\n<main>\n{}</main>\n{script}</body>\n</html>\n",
                escape(self.title), self.head, self.body
            ))
    }
}

pub fn error(status: StatusCode, message: &str) -> HttpResponse {
    Page {
        status,
        title: "Cannot connect the application",
        head: "",
        body: &format!(
            "<h1>Cannot connect the application</h1>\n<p>{}</p>\n",
            escape(message)
        ),
        script: None,
    }
    .render()
}

/// Opens the same address again, this time from a page of this site.
///
/// The session cookie is `SameSite=Strict`, so browsers don't send it when the user comes from
/// another site, even if they are logged in.
pub fn reopen(url: &str) -> HttpResponse {
    let url = escape(url);
    Page {
        status: StatusCode::OK,
        title: "Connecting",
        head: &format!("<meta http-equiv=\"refresh\" content=\"0;url={url}\">\n"),
        body: &format!("<p><a href=\"{url}\">Continue to LLDAP</a></p>\n"),
        script: None,
    }
    .render()
}

pub struct LoginPage<'a> {
    pub action: &'a str,
    pub client_name: &'a str,
    /// The query of the authorization request, to come back to it.
    pub request: &'a str,
    pub username: &'a str,
    pub failed: bool,
}

impl LoginPage<'_> {
    pub fn render(self) -> HttpResponse {
        let error = if self.failed {
            "<p class=\"error\" role=\"alert\">Wrong username or password.</p>\n"
        } else {
            ""
        };
        Page {
            status: if self.failed {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::OK
            },
            title: "Log in",
            head: "",
            body: &format!(
                "<h1>Log in to LLDAP</h1>\n<p>The application “{}” asks for access. You will confirm it on the next page.</p>\n{error}<form method=\"post\" action=\"{}\">\n<input type=\"hidden\" name=\"request\" value=\"{}\">\n<label for=\"username\">Username</label>\n<input id=\"username\" name=\"username\" value=\"{}\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required autofocus>\n<label for=\"password\">Password</label>\n<input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>\n<div class=\"actions\"><button type=\"submit\" class=\"primary\">Log in</button></div>\n</form>\n",
                escape(self.client_name),
                escape(self.action),
                escape(self.request),
                escape(self.username),
            ),
            script: Some(SUBMIT_ONCE_SCRIPT),
        }
        .render()
    }
}

pub struct ConsentPage<'a> {
    pub action: &'a str,
    pub client_name: &'a str,
    pub redirect_host: &'a str,
    pub user: &'a str,
    pub reads_whole_directory: bool,
    /// The application asked to change the directory too. The user allows that separately.
    pub asks_to_write: bool,
    pub is_admin: bool,
    pub switch_user_url: &'a str,
    /// The authorization request, signed for this user and session.
    pub request: &'a str,
}

impl ConsentPage<'_> {
    pub fn render(self) -> HttpResponse {
        let scope = if self.reads_whole_directory {
            "all the users, groups and attributes of this directory"
        } else {
            "your own profile and groups"
        };
        let (limit, write) = if !self.asks_to_write {
            (
                "It will not be able to change anything, or to see passwords.",
                "",
            )
        } else if self.is_admin {
            (
                "It will not be able to see passwords.",
                "<label class=\"check\"><input type=\"checkbox\" name=\"write\" value=\"yes\"><span>Also let it create groups and change who is in them. Other systems take their groups from this directory, so this can give people access there. It cannot change the groups that give rights in LLDAP itself.</span></label>\n",
            )
        } else {
            (
                "It will not be able to see passwords.",
                "<label class=\"check\"><input type=\"checkbox\" name=\"write\" value=\"yes\"><span>Also let it create groups and change who is in them. Only administrators can do that, so this has no effect unless you become one.</span></label>\n",
            )
        };
        let access = format!(
            "It will be able to read {scope}, as you can. If your rights change, so does what it can read. {limit}"
        );
        Page {
            status: StatusCode::OK,
            title: "Connect an application",
            head: "",
            body: &format!(
                "<h1>Let “{}” access LLDAP as {}?</h1>\n<p>{access}</p>\n<p class=\"muted\">The application chose its name itself. The answer goes to <strong>{}</strong>: continue only if you started this connection.</p>\n<form method=\"post\" action=\"{}\">\n<input type=\"hidden\" name=\"request\" value=\"{}\">\n{write}<div class=\"actions\">\n<button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>\n<button type=\"submit\" name=\"decision\" value=\"approve\" class=\"primary\">Allow</button>\n</div>\n</form>\n<p class=\"muted\"><a href=\"{}\">Use another account</a></p>\n",
                escape(self.client_name),
                escape(self.user),
                escape(self.redirect_host),
                escape(self.action),
                escape(self.request),
                escape(self.switch_user_url),
            ),
            script: Some(SUBMIT_ONCE_SCRIPT),
        }
        .render()
    }
}
