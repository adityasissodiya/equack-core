//! Pinned control-plane configuration (out-of-band trust anchors).
//!
//! Replay accepts a control event only if the event signature is valid and
//! its author holds the matching right in this configuration:
//!
//! | Control event                                   | Required right           |
//! |-------------------------------------------------|--------------------------|
//! | `IssuerKey`, `IssuerKeyRevoke`, `StatusListChunk` for issuer `I` | `trust_for` contains `I` |
//! | `Grant`, `KeyGrant` that cite a credential issued by `I` | `grant_for` contains `I` or `"*"` |
//! | `Revoke`                                        | `revoke = true`          |
//!
//! The configuration is not carried in the log. Every replica must use the
//! same configuration to compute the same decisions, so audit runs record
//! its digest (`AuthorityConfig::digest`).
//!
//! Authorization mode (`AuthorizationMode`):
//!
//! - `enforced` (default, also for an empty or a parsed file without a
//!   `mode` key): every validly signed DATA event must pass the credential
//!   gate, whether or not the history contains GRANT/REVOKE events. With no
//!   accepted GRANT there is no epoch, so no DATA event applies.
//! - `legacy-compat` (explicit opt-in only): the automatic rule of replay
//!   rules v1/v2. If the activated history contains no GRANT and no REVOKE
//!   event (checked on the raw payloads, before any authority check), every
//!   validly signed DATA event applies without credential authorization;
//!   otherwise the gate is evaluated as in `enforced`. This mode is outside
//!   the credential-enforcement guarantee. It exists for CRDT-only tests and
//!   the DATA-only performance baseline.
//!
//! The mode is part of `AuthorityConfig::digest`, so an audit run recorded
//! under one mode is stale under the other.
//!
//! Scope of this contract: the prototype has one shared authorization scope
//! (the static role/tag table in `policy.rs`). A `Revoke` from an authorized
//! key closes every open epoch with the same `(subject, role)` and an
//! intersecting tag scope, whichever issuer's credential opened that epoch.
//! The configuration is static. It does not implement delegation, rotation
//! of the control keys, or governance of who may change the configuration.
//!
//! File format (`trust/authority.toml`, selected by `ECAC_AUTHORITY` in the CLI):
//!
//! ```toml
//! mode = "enforced"              # optional; "enforced" (default) or "legacy-compat"
//!
//! [[principal]]
//! name = "issuer-A controller"   # optional label, not part of the digest
//! pk = "<64 hex chars: Ed25519 public key>"
//! trust_for = ["issuer-A"]
//! grant_for = ["issuer-A"]
//! revoke = false
//! ```
//!
//! Migration from digest domain `ECAC_AUTHORITY_V1`: files without `mode`
//! keep their rights and now select `enforced`. Their digest changes (new
//! domain, mode included), so audit runs recorded before this change are
//! reported as stale, never as verified under the new rules.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use serde::Deserialize;

use crate::crypto::PublicKeyBytes;

/// Domain tag for `AuthorityConfig::digest`.
/// V2: the authorization mode is part of the digest (V1 had no mode).
pub const AUTHORITY_DIGEST_DOMAIN: &[u8] = b"ECAC_AUTHORITY_V2";

/// Wildcard entry for `grant_for`: the key may grant credentials of any issuer.
pub const ANY_ISSUER: &str = "*";

/// How replay applies the credential gate to DATA events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorizationMode {
    /// Every validly signed DATA event must pass the credential gate.
    #[default]
    Enforced,
    /// Legacy automatic rule (explicit opt-in): a history without raw GRANT
    /// and REVOKE events applies every validly signed DATA event without
    /// credential authorization. Outside the credential-enforcement guarantee.
    LegacyCompat,
}

impl AuthorizationMode {
    /// Stable name used in the TOML file, the digest and tool output.
    pub fn label(&self) -> &'static str {
        match self {
            AuthorizationMode::Enforced => "enforced",
            AuthorizationMode::LegacyCompat => "legacy-compat",
        }
    }

    /// Parse an exact mode name. Unknown names are rejected.
    pub fn parse(s: &str) -> Result<Self, AuthorityError> {
        match s {
            "enforced" => Ok(AuthorizationMode::Enforced),
            "legacy-compat" => Ok(AuthorizationMode::LegacyCompat),
            other => Err(AuthorityError::BadMode(other.to_string())),
        }
    }
}

impl fmt::Display for AuthorizationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Rights of one control key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalRights {
    /// Issuer ids for which this key may publish TRUST events.
    pub trust_for: BTreeSet<String>,
    /// Issuer ids whose credentials this key may grant (`"*"` = any issuer).
    pub grant_for: BTreeSet<String>,
    /// The key may emit `Revoke` events.
    pub revoke: bool,
}

/// Static, explicit authority configuration. An empty configuration
/// authorizes no control event and enforces the credential gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorityConfig {
    principals: BTreeMap<PublicKeyBytes, PrincipalRights>,
    mode: AuthorizationMode,
}

#[derive(Debug)]
pub enum AuthorityError {
    Io(std::io::Error),
    Toml(toml::de::Error),
    BadKeyHex(String),
    DuplicatePrincipal(String),
    BadMode(String),
}

impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthorityError::Io(e) => write!(f, "authority config I/O error: {e}"),
            AuthorityError::Toml(e) => write!(f, "authority config TOML error: {e}"),
            AuthorityError::BadKeyHex(s) => {
                write!(f, "authority config: bad public key hex '{s}' (need 64 hex chars)")
            }
            AuthorityError::DuplicatePrincipal(s) => {
                write!(f, "authority config: duplicate principal {s}")
            }
            AuthorityError::BadMode(s) => write!(
                f,
                "authority config: unknown mode '{s}' (expected \"enforced\" or \"legacy-compat\")"
            ),
        }
    }
}

impl std::error::Error for AuthorityError {}

#[derive(Deserialize)]
struct FileFormat {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    principal: Vec<FilePrincipal>,
}

#[derive(Deserialize)]
struct FilePrincipal {
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
    pk: String,
    #[serde(default)]
    trust_for: Vec<String>,
    #[serde(default)]
    grant_for: Vec<String>,
    #[serde(default)]
    revoke: bool,
}

impl AuthorityConfig {
    /// Configuration that authorizes no control event (mode `enforced`).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Empty configuration in the explicit legacy mode (`legacy-compat`).
    /// For CRDT-only tests and the DATA-only baseline; outside the
    /// credential-enforcement guarantee.
    pub fn legacy_compat() -> Self {
        Self::empty().with_mode(AuthorizationMode::LegacyCompat)
    }

    /// True if no principal holds any right (the mode is not considered).
    pub fn is_empty(&self) -> bool {
        self.principals.is_empty()
    }

    /// Selected authorization mode.
    pub fn mode(&self) -> AuthorizationMode {
        self.mode
    }

    /// Select the authorization mode.
    pub fn with_mode(mut self, mode: AuthorizationMode) -> Self {
        self.mode = mode;
        self
    }

    /// Read-only view of the configured principals.
    pub fn principals(&self) -> &BTreeMap<PublicKeyBytes, PrincipalRights> {
        &self.principals
    }

    fn entry(&mut self, pk: PublicKeyBytes) -> &mut PrincipalRights {
        self.principals.entry(pk).or_default()
    }

    /// Allow `pk` to publish TRUST events for `issuer_id`.
    pub fn with_trust(mut self, pk: PublicKeyBytes, issuer_id: &str) -> Self {
        self.entry(pk).trust_for.insert(issuer_id.to_string());
        self
    }

    /// Allow `pk` to grant credentials issued by `issuer_id`.
    pub fn with_grant(mut self, pk: PublicKeyBytes, issuer_id: &str) -> Self {
        self.entry(pk).grant_for.insert(issuer_id.to_string());
        self
    }

    /// Allow `pk` to grant credentials of any issuer.
    pub fn with_grant_any(self, pk: PublicKeyBytes) -> Self {
        self.with_grant(pk, ANY_ISSUER)
    }

    /// Allow `pk` to emit `Revoke` events.
    pub fn with_revoke(mut self, pk: PublicKeyBytes) -> Self {
        self.entry(pk).revoke = true;
        self
    }

    /// May `author` publish IssuerKey / IssuerKeyRevoke / StatusListChunk for `issuer_id`?
    pub fn may_publish_trust(&self, author: &PublicKeyBytes, issuer_id: &str) -> bool {
        self.principals
            .get(author)
            .map(|r| r.trust_for.contains(issuer_id))
            .unwrap_or(false)
    }

    /// May `author` grant a credential whose verified issuer is `credential_issuer`?
    pub fn may_grant(&self, author: &PublicKeyBytes, credential_issuer: &str) -> bool {
        self.principals
            .get(author)
            .map(|r| r.grant_for.contains(ANY_ISSUER) || r.grant_for.contains(credential_issuer))
            .unwrap_or(false)
    }

    /// May `author` emit a `Revoke`?
    pub fn may_revoke(&self, author: &PublicKeyBytes) -> bool {
        self.principals.get(author).map(|r| r.revoke).unwrap_or(false)
    }

    /// Deterministic digest of the mode and the rights (labels are not
    /// included). Layout: domain, length-prefixed mode label, principal count,
    /// then per principal: key, trust_for, grant_for, revoke flag.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(AUTHORITY_DIGEST_DOMAIN);
        let mode = self.mode.label().as_bytes();
        h.update(&(mode.len() as u64).to_be_bytes());
        h.update(mode);
        h.update(&(self.principals.len() as u64).to_be_bytes());
        for (pk, r) in &self.principals {
            h.update(pk);
            for set in [&r.trust_for, &r.grant_for] {
                h.update(&(set.len() as u64).to_be_bytes());
                for s in set {
                    h.update(&(s.len() as u64).to_be_bytes());
                    h.update(s.as_bytes());
                }
            }
            h.update(&[r.revoke as u8]);
        }
        h.finalize().into()
    }

    /// Parse the TOML file format described in the module documentation.
    /// A missing `mode` key selects `enforced`; an unknown name is an error.
    pub fn from_toml_str(s: &str) -> Result<Self, AuthorityError> {
        let parsed: FileFormat = toml::from_str(s).map_err(AuthorityError::Toml)?;
        let mut cfg = AuthorityConfig::empty();
        if let Some(m) = parsed.mode.as_deref() {
            cfg.mode = AuthorizationMode::parse(m)?;
        }
        for p in parsed.principal {
            let pk = parse_pk_hex(&p.pk).ok_or_else(|| AuthorityError::BadKeyHex(p.pk.clone()))?;
            if cfg.principals.contains_key(&pk) {
                return Err(AuthorityError::DuplicatePrincipal(p.pk));
            }
            cfg.principals.insert(
                pk,
                PrincipalRights {
                    trust_for: p.trust_for.into_iter().collect(),
                    grant_for: p.grant_for.into_iter().collect(),
                    revoke: p.revoke,
                },
            );
        }
        Ok(cfg)
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, AuthorityError> {
        let s = std::fs::read_to_string(path).map_err(AuthorityError::Io)?;
        Self::from_toml_str(&s)
    }

    /// Serialize to the TOML file format (used by fixture generators). The
    /// mode is always written explicitly.
    pub fn to_toml_string(&self) -> String {
        let mut out = String::from(
            "# Pinned control-plane configuration (see crates/core/src/authority.rs).\n",
        );
        out.push_str(&format!("mode = \"{}\"\n", self.mode.label()));
        for (pk, r) in &self.principals {
            out.push_str("\n[[principal]]\n");
            out.push_str(&format!("pk = \"{}\"\n", to_hex(pk)));
            out.push_str(&format!("trust_for = {}\n", toml_list(&r.trust_for)));
            out.push_str(&format!("grant_for = {}\n", toml_list(&r.grant_for)));
            out.push_str(&format!("revoke = {}\n", r.revoke));
        }
        out
    }
}

fn toml_list(set: &BTreeSet<String>) -> String {
    let items: Vec<String> = set
        .iter()
        .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    format!("[{}]", items.join(", "))
}

fn to_hex(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 0x0f) as usize] as char);
    }
    s
}

fn parse_pk_hex(s: &str) -> Option<PublicKeyBytes> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let b = s.as_bytes();
    for i in 0..32 {
        let hi = (b[2 * i] as char).to_digit(16)?;
        let lo = (b[2 * i + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_are_explicit_per_key() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let cfg = AuthorityConfig::empty()
            .with_trust(a, "issuer-A")
            .with_grant(a, "issuer-A")
            .with_revoke(b);
        assert!(cfg.may_publish_trust(&a, "issuer-A"));
        assert!(!cfg.may_publish_trust(&a, "issuer-B"));
        assert!(!cfg.may_publish_trust(&b, "issuer-A"));
        assert!(cfg.may_grant(&a, "issuer-A"));
        assert!(!cfg.may_grant(&a, "issuer-B"));
        assert!(!cfg.may_grant(&b, "issuer-A"));
        assert!(!cfg.may_revoke(&a));
        assert!(cfg.may_revoke(&b));
        let any = AuthorityConfig::empty().with_grant_any(b);
        assert!(any.may_grant(&b, "issuer-Z"));
        assert!(!AuthorityConfig::empty().may_revoke(&a));
    }

    #[test]
    fn toml_round_trip_preserves_digest() {
        let cfg = AuthorityConfig::empty()
            .with_trust([3u8; 32], "issuer-A")
            .with_grant_any([4u8; 32])
            .with_revoke([4u8; 32]);
        let s = cfg.to_toml_string();
        let back = AuthorityConfig::from_toml_str(&s).expect("parse");
        assert_eq!(cfg, back);
        assert_eq!(cfg.digest(), back.digest());
        assert_ne!(cfg.digest(), AuthorityConfig::empty().digest());
    }

    #[test]
    fn mode_defaults_to_enforced_and_is_bound_into_the_digest() {
        assert_eq!(AuthorityConfig::empty().mode(), AuthorizationMode::Enforced);
        assert_eq!(AuthorityConfig::default().mode(), AuthorizationMode::Enforced);
        let legacy = AuthorityConfig::legacy_compat();
        assert_eq!(legacy.mode(), AuthorizationMode::LegacyCompat);
        assert!(legacy.is_empty());
        assert_ne!(legacy.digest(), AuthorityConfig::empty().digest());

        // Same rights, different modes: different digests.
        let rights = AuthorityConfig::empty().with_trust([3u8; 32], "issuer-A").with_revoke([4u8; 32]);
        let rights_legacy = rights.clone().with_mode(AuthorizationMode::LegacyCompat);
        assert_eq!(rights.principals(), rights_legacy.principals());
        assert_ne!(rights.digest(), rights_legacy.digest());
    }

    #[test]
    fn toml_mode_is_optional_explicit_and_validated() {
        let pk = "05".repeat(32);
        let body = format!("[[principal]]\npk = \"{pk}\"\nrevoke = true\n");
        let plain = AuthorityConfig::from_toml_str(&body).expect("parse");
        assert_eq!(plain.mode(), AuthorizationMode::Enforced, "missing mode = enforced");
        let enf = AuthorityConfig::from_toml_str(&format!("mode = \"enforced\"\n{body}")).unwrap();
        assert_eq!(enf, plain);
        let leg = AuthorityConfig::from_toml_str(&format!("mode = \"legacy-compat\"\n{body}")).unwrap();
        assert_eq!(leg.mode(), AuthorizationMode::LegacyCompat);
        assert_eq!(leg.principals(), plain.principals());
        for bad in ["", "Enforced", "legacy", "compat", "permissive", "legacy_compat"] {
            match AuthorityConfig::from_toml_str(&format!("mode = \"{bad}\"\n")) {
                Err(AuthorityError::BadMode(s)) => assert_eq!(s, bad),
                other => panic!("mode {bad:?} must be rejected, got {other:?}"),
            }
        }
        // A non-string mode is a TOML type error.
        assert!(matches!(
            AuthorityConfig::from_toml_str("mode = 1\n"),
            Err(AuthorityError::Toml(_))
        ));
        // Writer always emits the mode; round trip keeps mode and digest.
        for cfg in [plain, leg, AuthorityConfig::legacy_compat(), AuthorityConfig::empty()] {
            let s = cfg.to_toml_string();
            assert!(s.contains(&format!("mode = \"{}\"", cfg.mode().label())));
            let back = AuthorityConfig::from_toml_str(&s).unwrap();
            assert_eq!(back, cfg);
            assert_eq!(back.digest(), cfg.digest());
        }
    }

    #[test]
    fn digest_layout_is_pinned() {
        // Pinned values: a change to the digest layout must be deliberate
        // (it makes every recorded audit run stale).
        let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut h = blake3::Hasher::new();
        h.update(b"ECAC_AUTHORITY_V2");
        h.update(&8u64.to_be_bytes());
        h.update(b"enforced");
        h.update(&0u64.to_be_bytes());
        let want: [u8; 32] = h.finalize().into();
        assert_eq!(hex(AuthorityConfig::empty().digest()), hex(want));
    }

    #[test]
    fn duplicate_principal_is_rejected() {
        let pk = "01".repeat(32);
        let s = format!("[[principal]]\npk = \"{pk}\"\n\n[[principal]]\npk = \"{pk}\"\nrevoke = true\n");
        assert!(matches!(
            AuthorityConfig::from_toml_str(&s),
            Err(AuthorityError::DuplicatePrincipal(_))
        ));
    }
}
