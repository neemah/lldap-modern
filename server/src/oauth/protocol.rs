//! The parts of OAuth that don't depend on the web server or on the database.

use anyhow::{Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use url::{Host, Url};

const MAX_REDIRECT_URI_LENGTH: usize = 2048;

/// What a client may do with a token. The tools that change the directory have a scope of their
/// own, which the user allows separately: a connection made without it cannot use them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Read,
    Write,
}

impl Scope {
    pub const ALL: &[Scope] = &[Scope::Read, Scope::Write];

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "lldap:read",
            Scope::Write => "lldap:write",
        }
    }

    fn from_str(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scopes(BTreeSet<Scope>);

impl Scopes {
    /// Parses a space-separated list. `None` if it is empty or has an unknown scope.
    pub fn parse(value: &str) -> Option<Self> {
        let scopes = value
            .split_ascii_whitespace()
            .map(Scope::from_str)
            .collect::<Option<BTreeSet<_>>>()?;
        (!scopes.is_empty()).then_some(Self(scopes))
    }

    pub fn contains(&self, scope: Scope) -> bool {
        self.0.contains(&scope)
    }

    pub fn is_subset(&self, other: &Self) -> bool {
        self.0.is_subset(&other.0)
    }

    /// Everything that a client can ask for.
    pub fn all() -> Self {
        Self(Scope::ALL.iter().copied().collect())
    }

    /// A connection that changes the directory also reads it, whatever the client asked for.
    pub fn with_read(&self) -> Self {
        let mut scopes = self.0.clone();
        scopes.insert(Scope::Read);
        Self(scopes)
    }

    /// What is left when the user doesn't allow changes.
    pub fn without_write(&self) -> Self {
        let mut scopes = self.0.clone();
        scopes.remove(&Scope::Write);
        // A client that only asked to write still gets a connection that works.
        scopes.insert(Scope::Read);
        Self(scopes)
    }
}

impl Default for Scopes {
    fn default() -> Self {
        Self([Scope::Read].into())
    }
}

impl std::fmt::Display for Scopes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scopes: Vec<_> = self.0.iter().map(|s| s.as_str()).collect();
        f.write_str(&scopes.join(" "))
    }
}

/// The public address of the server. It comes from the configuration and never from the headers of
/// a request, otherwise a forged header could put someone else's address in the metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerAddress {
    origin: String,
    /// Empty, or starting with a slash and without one at the end.
    base_path: String,
    is_secure: bool,
}

impl ServerAddress {
    pub fn new(http_url: &Url) -> Result<Self> {
        if !matches!(http_url.scheme(), "http" | "https") || http_url.host().is_none() {
            bail!("expected an http or https address, got {http_url}");
        }
        Ok(Self {
            origin: http_url.origin().ascii_serialization(),
            base_path: http_url.path().trim_end_matches('/').to_owned(),
            is_secure: http_url.scheme() == "https" || is_loopback(http_url),
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    pub fn is_secure(&self) -> bool {
        self.is_secure
    }

    pub fn issuer(&self) -> String {
        format!("{}{}", self.origin, self.base_path)
    }

    /// The address of the MCP server, to which the tokens are bound.
    pub fn resource(&self) -> String {
        format!("{}/mcp", self.issuer())
    }

    /// RFC 9728 puts the well-known part between the host and the path.
    pub fn resource_metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource{}/mcp",
            self.origin, self.base_path
        )
    }

    /// Clients disagree on the slash at the end of the address.
    pub fn is_resource(&self, value: &str) -> bool {
        value.trim_end_matches('/') == self.resource()
    }
}

/// Characters that a reader doesn't see, such as the ones that change the direction of the text
/// around them. With them, one name can pass for another.
pub fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

pub fn hash_secret(secret: &str) -> String {
    Sha256::digest(secret.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn random_string() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The prefix lets secret scanners, and people reading a log, recognize what leaked.
pub fn generate_secret(prefix: &str) -> String {
    format!("lldap_{prefix}_{}", random_string())
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

pub fn is_code_challenge(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

pub fn verify_code_challenge(verifier: &str, challenge: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier.bytes().all(is_unreserved)
        && URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) == challenge
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// https everywhere, plain http only for a client running on the user's own machine.
pub fn is_allowed_redirect_uri(value: &str) -> bool {
    if value.len() > MAX_REDIRECT_URI_LENGTH {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    url.host().is_some()
        && (url.scheme() == "https" || (url.scheme() == "http" && is_loopback(&url)))
}

/// Whether a client that registered `registered` may return to `requested`. They must be the same,
/// except for the port of a client on the user's own machine, which takes a free one each time
/// (RFC 8252, section 7.3).
pub fn is_same_redirect_uri(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let without_port = |value: &str| {
        let mut url = Url::parse(value).ok()?;
        if url.scheme() != "http" || !is_loopback(&url) {
            return None;
        }
        url.set_port(None).ok()?;
        Some(url)
    };
    is_allowed_redirect_uri(requested)
        && without_port(registered)
            .is_some_and(|registered| without_port(requested) == Some(registered))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(url: &str) -> ServerAddress {
        ServerAddress::new(&Url::parse(url).unwrap()).unwrap()
    }

    #[test]
    fn test_addresses() {
        for url in ["https://ldap.example.com", "https://ldap.example.com/"] {
            let address = address(url);
            assert_eq!(address.issuer(), "https://ldap.example.com");
            assert_eq!(address.resource(), "https://ldap.example.com/mcp");
            assert_eq!(
                address.resource_metadata_url(),
                "https://ldap.example.com/.well-known/oauth-protected-resource/mcp"
            );
            assert!(address.is_resource("https://ldap.example.com/mcp/"));
            assert!(!address.is_resource("https://ldap.example.com"));
        }
        let address = address("http://example.com:8080/lldap/");
        assert_eq!(address.issuer(), "http://example.com:8080/lldap");
        assert_eq!(address.resource(), "http://example.com:8080/lldap/mcp");
        assert_eq!(
            address.resource_metadata_url(),
            "http://example.com:8080/.well-known/oauth-protected-resource/lldap/mcp"
        );
        assert!(!address.is_secure());
    }

    #[test]
    fn test_redirect_uris() {
        for uri in [
            "https://example.com/callback?a=b",
            "http://localhost:1234/callback",
            "http://127.0.0.1/callback",
            "http://[::1]:1234/callback",
        ] {
            assert!(is_allowed_redirect_uri(uri), "{uri}");
        }
        for uri in [
            "http://example.com/callback",
            "http://localhost.example.com/callback",
            "https://user:pass@example.com/callback",
            "https://example.com/callback#fragment",
            "javascript:alert(1)",
            "data:text/html,hi",
            "/callback",
            "",
        ] {
            assert!(!is_allowed_redirect_uri(uri), "{uri}");
        }
        let long = format!("https://example.com/{}", "a".repeat(2048));
        assert!(!is_allowed_redirect_uri(&long));
    }

    #[test]
    fn test_same_redirect_uri() {
        for (registered, requested) in [
            (
                "https://example.com/callback",
                "https://example.com/callback",
            ),
            (
                "http://localhost:1234/callback",
                "http://localhost:5678/callback",
            ),
            (
                "http://localhost/callback",
                "http://localhost:5678/callback",
            ),
            (
                "http://127.0.0.1:1234/callback?a=b",
                "http://127.0.0.1/callback?a=b",
            ),
            ("http://[::1]:1234/callback", "http://[::1]:5678/callback"),
        ] {
            assert!(is_same_redirect_uri(registered, requested), "{requested}");
        }
        for (registered, requested) in [
            (
                "https://example.com/callback",
                "https://example.com:8443/callback",
            ),
            (
                "https://localhost:1234/callback",
                "https://localhost:5678/callback",
            ),
            (
                "http://localhost:1234/callback",
                "https://localhost:1234/callback",
            ),
            (
                "http://localhost:1234/callback",
                "http://127.0.0.1:1234/callback",
            ),
            (
                "http://localhost:1234/callback",
                "http://localhost:5678/other",
            ),
            (
                "http://localhost:1234/callback",
                "http://localhost:5678/callback?a=b",
            ),
            (
                "http://localhost:1234/callback",
                "http://localhost:5678/callback#a",
            ),
            (
                "http://localhost:1234/callback",
                "http://user@localhost:5678/callback",
            ),
            (
                "http://localhost:1234/callback",
                "http://localhost:1234@example.com/callback",
            ),
            (
                "http://localhost:1234/callback",
                "http://localhost.example.com:1234/callback",
            ),
        ] {
            assert!(!is_same_redirect_uri(registered, requested), "{requested}");
        }
    }

    #[test]
    fn test_code_challenge() {
        // From RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(is_code_challenge(challenge));
        assert!(verify_code_challenge(verifier, challenge));
        assert!(!verify_code_challenge(&verifier[1..], challenge));
        assert!(!verify_code_challenge(challenge, challenge));
        assert!(!is_code_challenge(&challenge[1..]));
    }

    #[test]
    fn test_scopes() {
        assert_eq!(Scopes::parse("lldap:read"), Some(Scopes::default()));
        assert_eq!(Scopes::parse("lldap:read lldap:write"), Some(Scopes::all()));
        assert_eq!(Scopes::parse("lldap:read lldap:admin"), None);
        assert_eq!(Scopes::parse(" "), None);
        assert_eq!(Scopes::default().to_string(), "lldap:read");
        assert_eq!(Scopes::all().to_string(), "lldap:read lldap:write");
        assert!(!Scopes::default().contains(Scope::Write));
        assert!(Scopes::default().is_subset(&Scopes::all()));
        assert!(!Scopes::all().is_subset(&Scopes::default()));
        for scopes in ["lldap:write", "lldap:read lldap:write", "lldap:read"] {
            let scopes = Scopes::parse(scopes).unwrap();
            assert_eq!(scopes.without_write(), Scopes::default());
            assert!(scopes.with_read().contains(Scope::Read));
            assert_eq!(
                scopes.with_read().contains(Scope::Write),
                scopes.contains(Scope::Write)
            );
        }
    }
}
