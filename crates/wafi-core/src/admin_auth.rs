//! Who may use the admin API. The admin token can do everything (automation,
//! the XDP guard); operators signed in through an identity provider
//! (extensions: `[admin_auth]`) can do what their role allows:
//!
//! | role | may |
//! | --- | --- |
//! | reader | read: state, lists, events, metrics |
//! | operator | also ban, throttle, purge caches, switch the under-attack mode |
//! | security_admin | also publish policies, virtual patches, JA4 bans, reset reputation |
//!
//! The console signs operators in once and keeps them in a signed session
//! cookie; writes made with the cookie must carry `X-WaFi-CSRF`. Signing
//! out revokes the session (a copy of the cookie stops working too). Every
//! write is audited with the operator's identity.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aws_lc_rs::hmac;
use http::Method;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Reader,
    Operator,
    SecurityAdmin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Reader => "reader",
            Role::Operator => "operator",
            Role::SecurityAdmin => "security_admin",
        }
    }
}

/// Someone using the admin API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operator {
    /// `token`, or `<provider>:<subject>`.
    pub id: String,
    /// A user name or e-mail, for the audit log.
    pub name: String,
    pub role: Role,
}

impl Operator {
    /// The admin token's holder.
    pub fn token() -> Self {
        Self {
            id: "token".into(),
            name: "admin token".into(),
            role: Role::SecurityAdmin,
        }
    }
}

/// Signs operators in (extensions).
pub trait AdminAuthenticator: Send + Sync {
    /// The operator a bearer token belongs to, if this authenticator vouches
    /// for it (and it maps to a role).
    fn bearer<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<Operator>>;
    /// Sign-in routes for the console (served without authentication).
    fn login_routes(&self) -> Option<wafi_http::router::Router> {
        None
    }
}

/// Write paths permitted to `Role::Operator` (operational triage only).
/// Every other non-`GET`/`HEAD` route — including security policy, rules,
/// keys, CRS, LLM node routing (`/admin/v1/nodes`), and future extensions —
/// fails closed to `Role::SecurityAdmin`.
const OPERATOR_WRITES: &[&str] = &[
    "/admin/v1/security/bans",
    "/admin/v1/security/throttles",
    "/admin/v1/security/asn_flags",
    "/admin/v1/security/under_attack",
    "/admin/v1/cache",
];

fn matches_route_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The role a request needs.
pub fn required_role(method: &Method, path: &str) -> Role {
    if method == Method::GET || method == Method::HEAD {
        Role::Reader
    } else if OPERATOR_WRITES
        .iter()
        .any(|p| matches_route_prefix(path, p))
    {
        Role::Operator
    } else {
        Role::SecurityAdmin
    }
}

/// The console's session cookie.
pub const COOKIE: &str = "wafi_admin";
/// The header writes made with the cookie must carry (a custom header:
/// cross-site pages cannot send it without a CORS preflight).
pub const CSRF_HEADER: &str = "x-wafi-csrf";

/// Signed values: console sessions, sign-in state.
pub struct Sessions {
    key: hmac::Key,
    /// Signed-out sessions until they would have expired (id -> expiry),
    /// kept in `dir/admin-revoked.json` across restarts.
    revoked: Mutex<HashMap<String, u64>>,
    revoked_file: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct Session {
    op: Operator,
    exp: u64,
    /// Identifies the session for revocation.
    #[serde(default)]
    sid: String,
}

impl Sessions {
    /// Key from `dir/admin-session.key`, created on first use; an ephemeral
    /// key without a state directory.
    pub fn open(dir: Option<&Path>) -> anyhow::Result<Self> {
        let mut secret = [0u8; 32];
        match dir.map(|d| d.join("admin-session.key")) {
            Some(path) => match std::fs::read_to_string(&path) {
                Ok(text) => {
                    let bytes = wafi_common::hex::decode(text.trim())?;
                    anyhow::ensure!(
                        bytes.len() == 32,
                        "{} is not a 32-byte hex key",
                        path.display()
                    );
                    secret.copy_from_slice(&bytes);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("{e}"))?;
                    if let Some(dir) = path.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    wafi_common::util::atomic_write(
                        &path,
                        wafi_common::hex::encode(secret).as_bytes(),
                        0o600,
                    )?;
                }
                Err(e) => return Err(e.into()),
            },
            None => getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("{e}"))?,
        }
        let revoked_file = dir.map(|d| d.join("admin-revoked.json"));
        let revoked = revoked_file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            revoked: Mutex::new(revoked),
            revoked_file,
        })
    }

    /// `value`, signed (for a purpose: values signed for one are refused
    /// for another).
    pub fn sign(&self, purpose: &str, value: &str) -> String {
        let payload = wafi_common::base64::encode_url(value.as_bytes());
        let tag = hmac::sign(&self.key, format!("{purpose}|{payload}").as_bytes());
        format!(
            "{payload}.{}",
            wafi_common::base64::encode_url(tag.as_ref())
        )
    }

    /// The value of something [`sign`](Self::sign) made for `purpose`.
    pub fn open_signed(&self, purpose: &str, signed: &str) -> Option<String> {
        let (payload, tag) = signed.split_once('.')?;
        let tag = wafi_common::base64::decode_url(tag).ok()?;
        hmac::verify(&self.key, format!("{purpose}|{payload}").as_bytes(), &tag).ok()?;
        String::from_utf8(wafi_common::base64::decode_url(payload).ok()?).ok()
    }

    /// A session cookie value for an operator.
    pub fn issue(&self, op: &Operator, ttl_secs: u64) -> String {
        let mut sid = [0u8; 16];
        getrandom::fill(&mut sid).expect("random bytes");
        let session = Session {
            op: op.clone(),
            exp: wafi_common::util::unix_now() as u64 + ttl_secs,
            sid: wafi_common::hex::encode(sid),
        };
        self.sign(
            "session",
            &serde_json::to_string(&session).unwrap_or_default(),
        )
    }

    fn session(&self, value: &str) -> Option<Session> {
        let session: Session = serde_json::from_str(&self.open_signed("session", value)?).ok()?;
        (session.exp > wafi_common::util::unix_now() as u64).then_some(session)
    }

    /// The operator of a valid, unexpired session cookie that was not
    /// signed out.
    pub fn verify(&self, value: &str) -> Option<Operator> {
        let session = self.session(value)?;
        // Sessions from before revocation existed have no id; they expire.
        if !session.sid.is_empty()
            && self
                .revoked
                .lock()
                .expect("revoked sessions")
                .contains_key(&session.sid)
        {
            return None;
        }
        Some(session.op)
    }

    /// Sign a session out: its cookie no longer works, wherever a copy is.
    /// Returns the operator it was.
    pub fn revoke(&self, value: &str) -> Option<Operator> {
        let session = self.session(value)?;
        let now = wafi_common::util::unix_now() as u64;
        let mut revoked = self.revoked.lock().expect("revoked sessions");
        revoked.retain(|_, exp| *exp > now);
        revoked.insert(session.sid, session.exp);
        if let Some(file) = &self.revoked_file
            && let Ok(json) = serde_json::to_vec(&*revoked)
            && let Err(e) = wafi_common::util::atomic_write(file, &json, 0o600)
        {
            tracing::warn!(error = %e, "could not keep the signed-out sessions");
        }
        Some(session.op)
    }
}

/// A cookie's value from the request headers.
pub fn cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == name).then_some(v)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ann(role: Role) -> Operator {
        Operator {
            id: "entra:1".into(),
            name: "ann@example.com".into(),
            role,
        }
    }

    #[test]
    fn roles_by_route() {
        assert_eq!(
            required_role(&Method::GET, "/admin/v1/security/policy"),
            Role::Reader
        );
        assert_eq!(
            required_role(&Method::PUT, "/admin/v1/security/bans/1.2.3.4"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::DELETE, "/admin/v1/cache"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::POST, "/admin/v1/security/policy"),
            Role::SecurityAdmin
        );
        assert_eq!(
            required_role(&Method::DELETE, "/admin/v1/security/reputation/1.2.3.4"),
            Role::SecurityAdmin
        );
        // Pass 5 Alert 5: unlisted write routes (e.g. LLM node table & future
        // extensions) and prefix-collision paths fail closed to SecurityAdmin.
        assert_eq!(
            required_role(&Method::PUT, "/admin/v1/nodes"),
            Role::SecurityAdmin
        );
        assert_eq!(
            required_role(&Method::POST, "/admin/v1/future_extension"),
            Role::SecurityAdmin
        );
        assert_eq!(
            required_role(&Method::DELETE, "/admin/v1/cache_evil"),
            Role::SecurityAdmin
        );
        assert_eq!(
            required_role(&Method::PUT, "/admin/v1/security/throttles/1.2.3.4"),
            Role::Operator
        );
        assert_eq!(
            required_role(&Method::PUT, "/admin/v1/security/under_attack"),
            Role::Operator
        );
        assert!(Role::Reader < Role::Operator && Role::Operator < Role::SecurityAdmin);
    }

    #[test]
    fn sessions_are_signed_and_expire() {
        let dir =
            std::env::temp_dir().join(format!("wafi-sessions-{}", wafi_common::rand::u64(..)));
        let sessions = Sessions::open(Some(&dir)).unwrap();
        let cookie = sessions.issue(&ann(Role::Operator), 60);
        assert_eq!(sessions.verify(&cookie), Some(ann(Role::Operator)));
        // The key survives restarts.
        assert_eq!(
            Sessions::open(Some(&dir)).unwrap().verify(&cookie),
            Some(ann(Role::Operator))
        );
        // Another key, a tampered value, an expired one, another purpose.
        assert_eq!(Sessions::open(None).unwrap().verify(&cookie), None);
        let (payload, tag) = cookie.split_once('.').unwrap();
        let forged = wafi_common::base64::encode_url(
            String::from_utf8(wafi_common::base64::decode_url(payload).unwrap())
                .unwrap()
                .replace("operator", "security_admin"),
        );
        assert_eq!(sessions.verify(&format!("{forged}.{tag}")), None);
        assert_eq!(
            sessions.verify(&sessions.issue(&ann(Role::Reader), 0)),
            None
        );
        assert_eq!(sessions.open_signed("login", &cookie), None);

        // Signed out: the cookie stops working, after a restart too; other
        // sessions go on.
        let other = sessions.issue(&ann(Role::Reader), 60);
        assert_eq!(sessions.revoke(&cookie), Some(ann(Role::Operator)));
        assert_eq!(sessions.verify(&cookie), None);
        assert_eq!(Sessions::open(Some(&dir)).unwrap().verify(&cookie), None);
        assert_eq!(sessions.verify(&other), Some(ann(Role::Reader)));
        assert_eq!(sessions.revoke("garbage"), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cookies_from_headers() {
        let mut h = http::HeaderMap::new();
        h.append(
            http::header::COOKIE,
            "a=1; wafi_admin=xyz".parse().unwrap(),
        );
        assert_eq!(cookie(&h, COOKIE), Some("xyz"));
        assert_eq!(cookie(&h, "b"), None);
    }
}
