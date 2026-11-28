//! Product-local vault API used by `neutrino-app` `#[server]` wrappers.
//!
//! These functions implement create / list / reveal / rotate / delete / ping
//! against [`crate::ValenceSealedStore`]. Validation messages never include
//! plaintext secret values.
//!
//! Authorization: list is browsable metadata; reveal/delete/rotate require
//! per-secret Gauge permissions (checked via the store's request actor).
//! Audit attribution: pass the request actor via [`store_from_valence_for_request`] while
//! keeping system Valence for ORM when the host uses a control-plane lane.

use std::collections::HashMap;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use valence::{Model, StringPredicate, Valence};

use crate::audit::prev_ref;
use crate::canonical_secret_id::canonical_secret_id;
use crate::error::{NeutrinoError, NeutrinoResult};
use crate::generated::{NeutrinoSecret, NeutrinoSecretAuditEvent, NeutrinoSecretAuditEventOutcome};
use crate::instrumentation::append_valence_audit_event_with_detail;
use crate::sealed_store::{
    audit_actor_from_valence, list_secrets, list_version_meta, normalize_owner_subject_value,
    record_refused_reveal, ListedSecret, ValenceSealedStore,
};
use crate::secret_store::{PutSecretRequest, SecretId, SecretStore};
use crate::vault_gauge::{
    actor_can_secret, auth_valence_for_store, ensure_actor_can_secret,
    ensure_secret_permission_bundle, user_id_from_actor_label, RequestActor, NEUTRINO_SECRET,
};
use gauge::resource_permissions::{actor_resource_ids_with_any, ResourceAction};

async fn ensure_vault_reveal(store: &ValenceSealedStore, secret_id: &str) -> NeutrinoResult<()> {
    let auth_v = auth_valence_for_store(store);
    ensure_actor_can_secret(&auth_v, secret_id, ResourceAction::Reveal).await
}

async fn ensure_vault_edit(store: &ValenceSealedStore, secret_id: &str) -> NeutrinoResult<()> {
    let auth_v = auth_valence_for_store(store);
    ensure_actor_can_secret(&auth_v, secret_id, ResourceAction::Edit).await
}

async fn ensure_vault_delete(store: &ValenceSealedStore, secret_id: &str) -> NeutrinoResult<()> {
    let auth_v = auth_valence_for_store(store);
    ensure_actor_can_secret(&auth_v, secret_id, ResourceAction::Delete).await
}

/// Row for vault list views (no ciphertext / plaintext).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultSecretRow {
    /// Secret id.
    pub id: String,
    /// Human-readable secret name.
    pub name: String,
    /// Scope path the secret is stored under (e.g. `/gluon/provider_account/...`).
    pub scope_path: String,
    /// Secret kind/category (free-form, product-defined).
    pub kind: String,
    /// Current version number (increments on rotate).
    pub current_version: i64,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
}

/// One-shot reveal payload (base64 for JSON-safe transport).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevealedVaultSecret {
    /// Base64-encoded plaintext; zeroized on drop.
    pub plaintext_b64: String,
}

impl std::fmt::Debug for RevealedVaultSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevealedVaultSecret")
            .field("plaintext_b64", &"[REDACTED]")
            .finish()
    }
}

impl Drop for RevealedVaultSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.plaintext_b64.zeroize();
    }
}

fn require_trimmed(field: &'static str, value: &str) -> NeutrinoResult<String> {
    let trimmed = value.trim().to_string();
    if trimmed.is_empty() {
        return Err(NeutrinoError::validation(
            field,
            format!("{field} is required."),
        ));
    }
    Ok(trimmed)
}

fn require_plaintext(plaintext: String) -> NeutrinoResult<Vec<u8>> {
    let bytes = plaintext.into_bytes();
    if bytes.is_empty() {
        return Err(NeutrinoError::validation(
            "Plaintext",
            "Plaintext is required.",
        ));
    }
    Ok(bytes)
}

fn require_new_plaintext(new_plaintext: String) -> NeutrinoResult<Vec<u8>> {
    let bytes = new_plaintext.into_bytes();
    if bytes.is_empty() {
        return Err(NeutrinoError::validation(
            "New plaintext",
            "New plaintext is required.",
        ));
    }
    Ok(bytes)
}

fn require_secret_id(id: &str) -> NeutrinoResult<String> {
    require_trimmed("Secret id", id)
}

fn row_from_listed(r: ListedSecret) -> VaultSecretRow {
    VaultSecretRow {
        id: r.id,
        name: r.name,
        scope_path: r.scope_path,
        kind: r.kind,
        current_version: r.current_version,
        created_at: r.created_at.to_rfc3339(),
    }
}

async fn listed_for_id(valence: &Valence, sid: &str) -> NeutrinoResult<ListedSecret> {
    let listed = list_secrets(valence, None).await?;
    listed
        .into_iter()
        .find(|r| r.id == sid)
        .ok_or_else(|| NeutrinoError::not_found(sid))
}

/// Verifies that the sealed store can be reached (health check).
pub async fn neutrino_vault_ping(store: &ValenceSealedStore) -> NeutrinoResult<()> {
    store.ping().await
}

/// Lists non-sensitive metadata for vault secrets (browsable by decision).
///
/// When `scope_prefix` is `None` or trims empty, returns every row the actor may browse.
/// Otherwise keeps rows whose `scope_path` matches
/// [`crate::scope_path_matches_prefix`]. The returned DTO excludes ciphertext and
/// `owner_subject_json`; reveal/delete/rotate still enforce per-secret Gauge
/// permissions separately.
pub async fn list_vault_secrets(
    valence: &Valence,
    scope_prefix: Option<&str>,
) -> NeutrinoResult<Vec<VaultSecretRow>> {
    let listed = list_secrets(valence, scope_prefix).await?;
    Ok(listed
        .into_iter()
        .filter(|r| !r.id.is_empty())
        .map(row_from_listed)
        .collect())
}

/// Creates a new secret (version 1).
pub async fn create_vault_secret(
    store: &ValenceSealedStore,
    name: String,
    scope_path: String,
    kind: String,
    plaintext: String,
    owner_actor: String,
) -> NeutrinoResult<VaultSecretRow> {
    let name = require_trimmed("Name", &name)?;
    let scope_path = require_trimmed("Scope path", &scope_path)?;
    let kind = require_trimmed("Kind", &kind)?;
    let pt = require_plaintext(plaintext)?;

    let pref = store
        .put(PutSecretRequest {
            name: name.clone(),
            scope_path: scope_path.clone(),
            kind: kind.clone(),
            plaintext: pt,
            owner_actor,
        })
        .await?;

    Ok(VaultSecretRow {
        id: pref.id.0,
        name,
        scope_path,
        kind,
        current_version: pref.version,
        created_at: Utc::now().to_rfc3339(),
    })
}

/// Returns the current version plaintext (base64) when the store actor is authorized.
///
/// A caller without Reveal gets [`NeutrinoError::AccessDenied`], and the refusal is
/// recorded as a `ReadRefused` activity row under the caller's own Valence (see
/// [`list_secret_activity`]).
///
/// # Errors
///
/// [`NeutrinoError::Validation`] for a blank id, [`NeutrinoError::NotFound`] for an unknown
/// one, [`NeutrinoError::AccessDenied`] without Reveal, and store failures otherwise.
pub async fn reveal_vault_secret(
    store: &ValenceSealedStore,
    id: String,
) -> NeutrinoResult<RevealedVaultSecret> {
    let sid = require_secret_id(&id)?;
    let meta = listed_for_id(store.valence.as_ref(), &sid).await?;
    if let Err(refused) = ensure_vault_reveal(store, &sid).await {
        if matches!(refused, NeutrinoError::AccessDenied { .. }) {
            record_refused_reveal(
                store,
                &sid,
                meta.current_version,
                &meta.scope_path,
                &meta.name,
            )
            .await?;
        }
        return Err(refused);
    }
    let revealed = store.get(&SecretId(sid)).await?;
    Ok(RevealedVaultSecret {
        plaintext_b64: B64.encode(revealed.plaintext.as_slice()),
    })
}

/// Deletes a secret and all versions when the store actor is authorized.
///
/// [`ValenceSealedStore::delete`] audits, runs synchronous Valence `delete_now`
/// (secret + cascaded versions), then tears down the Gauge permission bundle.
pub async fn delete_vault_secret(store: &ValenceSealedStore, id: String) -> NeutrinoResult<()> {
    let sid = require_secret_id(&id)?;
    let _meta = listed_for_id(store.valence.as_ref(), &sid).await?;
    ensure_vault_delete(store, &sid).await?;
    store.delete(&SecretId(sid)).await
}

/// Rotates ciphertext to a new version and returns updated metadata.
pub async fn rotate_vault_secret(
    store: &ValenceSealedStore,
    id: String,
    new_plaintext: String,
    actor: &str,
) -> NeutrinoResult<VaultSecretRow> {
    let sid = require_secret_id(&id)?;
    let _meta = listed_for_id(store.valence.as_ref(), &sid).await?;
    ensure_vault_edit(store, &sid).await?;
    let pt = require_new_plaintext(new_plaintext)?;

    let cref = store.rotate(&SecretId(sid.clone()), pt, actor).await?;
    let _ = cref;

    let listed = list_secrets(store.valence.as_ref(), None).await?;
    let row = listed
        .into_iter()
        .find(|r| r.id == sid)
        .ok_or_else(|| NeutrinoError::not_found(&sid))?;

    Ok(row_from_listed(row))
}

/// Error-message token on a `denied` audit row for a caller without the needed grant.
pub(crate) const REFUSAL_NO_ACCESS: &str = "no_access";
/// Error-message token for a step-up code that was already used.
const REFUSAL_CODE_REUSED: &str = "code_reused";
/// Error-message token for a wrong step-up code.
const REFUSAL_CODE_WRONG: &str = "code_wrong";

/// Largest page [`list_secret_activity`] returns.
pub const MAX_ACTIVITY_PAGE: u32 = 200;

/// One stored version of a secret, without its value.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretVersionRow {
    /// Version number (1 for the first value; each rotate adds one).
    pub version: u32,
    /// Who stored it: a user id, or the stored label for a service.
    pub stored_by: String,
    /// When it was stored.
    pub stored_at: DateTime<Utc>,
    /// Whether this is the value a reveal returns now.
    pub current: bool,
}

/// Which activity rows [`list_secret_activity`] returns.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivityFilter {
    /// Only reads and refused reads.
    pub reads_only: bool,
}

/// What happened in one activity row.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SecretActivityAction {
    /// The secret was stored.
    Created,
    /// The value was read (reveal or lease).
    Read,
    /// A read was refused.
    ReadRefused,
    /// A new value was stored.
    Rotated,
    /// The name or kind changed; see [`SecretActivityRow::renamed`].
    Renamed,
    /// The secret was deleted.
    Deleted,
}

/// Why a read was refused.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RefusalReason {
    /// The caller has no Reveal grant on the secret.
    NoAccess,
    /// The step-up code was already used.
    CodeReused,
    /// The step-up code was wrong.
    CodeWrong,
    /// Anything else (for example an archived version).
    Other,
}

/// How one activity row ended.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Outcome {
    /// The action went through.
    Done,
    /// The action was refused.
    Refused {
        /// Why.
        reason: RefusalReason,
    },
}

/// Old and new name of a rename.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RenameDetail {
    /// Name before the rename.
    pub from: String,
    /// Name after the rename.
    pub to: String,
}

/// One row of a secret's activity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretActivityRow {
    /// When it happened.
    pub at: DateTime<Utc>,
    /// Who did it: a user id, or the stored label for a service user (`service:<name>`).
    pub actor: String,
    /// What happened.
    pub action: SecretActivityAction,
    /// The version the action touched, when there was one.
    pub version: Option<u32>,
    /// How it ended.
    pub outcome: Outcome,
    /// For [`SecretActivityAction::Renamed`], the old and new name.
    pub renamed: Option<RenameDetail>,
}

/// One page of rows, newest first.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Page<T> {
    /// Rows on this page.
    pub items: Vec<T>,
    /// Pass back as `cursor` for the next page; `None` on the last page.
    pub next_cursor: Option<String>,
}

/// Which actions the caller holds on one secret.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one flag per Gauge action, the shape the secret page reads"
)]
pub struct SecretAbilities {
    /// See it in lists and read its version history.
    pub view: bool,
    /// Read its value.
    pub reveal: bool,
    /// Rotate or rename it.
    pub edit: bool,
    /// Delete it.
    pub delete: bool,
    /// Manage who has access (owners).
    pub maintain: bool,
    /// Read its activity (See activity).
    pub audit: bool,
}

impl SecretAbilities {
    const ALL: Self = Self {
        view: true,
        reveal: true,
        edit: true,
        delete: true,
        maintain: true,
        audit: true,
    };

    const fn set(&mut self, action: ResourceAction, held: bool) {
        match action {
            ResourceAction::View => self.view = held,
            ResourceAction::Reveal => self.reveal = held,
            ResourceAction::Edit => self.edit = held,
            ResourceAction::Delete => self.delete = held,
            ResourceAction::Maintain => self.maintain = held,
            ResourceAction::Audit => self.audit = held,
            _ => {}
        }
    }
}

fn version_u32(version: i64) -> NeutrinoResult<u32> {
    u32::try_from(version).map_err(|_| {
        NeutrinoError::service(
            "secret_version",
            anyhow::anyhow!("stored version {version} is out of range"),
        )
    })
}

/// A user id for `user:<id>` labels; any other label as stored.
fn display_actor(label: &str) -> String {
    if label.trim_start().starts_with("user:") {
        if let Some(id) = user_id_from_actor_label(label) {
            return id;
        }
    }
    label.to_string()
}

fn refusal_reason(error_message: &str) -> RefusalReason {
    match error_message.trim() {
        REFUSAL_NO_ACCESS => RefusalReason::NoAccess,
        REFUSAL_CODE_REUSED => RefusalReason::CodeReused,
        REFUSAL_CODE_WRONG => RefusalReason::CodeWrong,
        _ => RefusalReason::Other,
    }
}

/// Map a stored audit action and outcome to an activity action, or `None` for rows the
/// page does not show (lookups of missing secrets, failures, grace extensions).
fn activity_action(
    action: &str,
    outcome: &NeutrinoSecretAuditEventOutcome,
) -> Option<SecretActivityAction> {
    use NeutrinoSecretAuditEventOutcome as O;
    match (action, outcome) {
        ("put", O::Ok) => Some(SecretActivityAction::Created),
        ("get" | "reveal" | "lease", O::Ok) => Some(SecretActivityAction::Read),
        ("get" | "reveal" | "lease", O::Denied) => Some(SecretActivityAction::ReadRefused),
        ("rotate", O::Ok) => Some(SecretActivityAction::Rotated),
        ("rename", O::Ok) => Some(SecretActivityAction::Renamed),
        ("delete", O::Ok) => Some(SecretActivityAction::Deleted),
        _ => None,
    }
}

fn rename_detail(detail: &serde_json::Value) -> Option<RenameDetail> {
    serde_json::from_value(detail.clone()).ok()
}

/// Opaque activity cursor: `<unix seconds>|<chain position>` of the last row returned.
fn encode_cursor(at: DateTime<Utc>, seq: u64) -> String {
    format!("{}|{seq}", at.timestamp())
}

fn decode_cursor(cursor: &str) -> NeutrinoResult<(i64, u64)> {
    let invalid = || NeutrinoError::validation("Cursor", "Cursor is not valid.");
    let (secs, seq) = cursor.split_once('|').ok_or_else(invalid)?;
    let secs = secs.parse::<i64>().map_err(|_| invalid())?;
    let seq = seq.parse::<u64>().map_err(|_| invalid())?;
    Ok((secs, seq))
}

/// Each event's position along the secret's chain, counting from 1 at the oldest; events off
/// the chain are left out (they sort as 0).
///
/// SQLite keeps whole seconds, so events in one second tie on time; the chain says which
/// came first.
fn chain_positions(events: &[NeutrinoSecretAuditEvent]) -> HashMap<String, u64> {
    let mut next: HashMap<String, String> = HashMap::new();
    for e in events {
        if let Some(rid) = e.id() {
            next.entry(prev_ref(e.prev_event_hash()).to_string())
                .or_insert_with(|| rid.id().to_string());
        }
    }
    let mut positions = HashMap::new();
    let mut cursor = "genesis".to_string();
    let mut n = 0_u64;
    while let Some(id) = next.get(&cursor) {
        if positions.contains_key(id) {
            break;
        }
        n += 1;
        positions.insert(id.clone(), n);
        cursor.clone_from(id);
    }
    positions
}

/// Lists a secret's stored versions, newest first, without their values.
///
/// Needs View on the secret. Old values stay readable through
/// [`ValenceSealedStore::reveal_at_version`], which needs Reveal.
///
/// # Errors
///
/// [`NeutrinoError::Validation`] for a blank id, [`NeutrinoError::AccessDenied`] without
/// View, [`NeutrinoError::NotFound`] when the secret is gone, and
/// [`NeutrinoError::Service`] when a read fails.
pub async fn list_secret_versions(
    v: &Valence,
    secret_id: &str,
) -> NeutrinoResult<Vec<SecretVersionRow>> {
    let sid = canonical_secret_id(secret_id)?;
    ensure_actor_can_secret(v, &sid, ResourceAction::View).await?;
    let secret = NeutrinoSecret::get(&sid, v, valence::use_!(r"When someone opens a secret's **version history**, we load its **current version number**—not the secret itself—so the page can mark which version is in use."))
        .await
        .map_err(|e| NeutrinoError::service("list_secret_versions", e))?
        .ok_or_else(|| NeutrinoError::not_found(&sid))?;
    let current = *secret.current_version();
    let mut rows = list_version_meta(v, &sid)
        .await?
        .into_iter()
        .map(|m| {
            Ok(SecretVersionRow {
                version: version_u32(*m.version_num())?,
                stored_by: display_actor(m.stored_by()),
                stored_at: *m.stored_at(),
                current: *m.version_num() == current,
            })
        })
        .collect::<NeutrinoResult<Vec<_>>>()?;
    rows.sort_by_key(|r| std::cmp::Reverse(r.version));
    Ok(rows)
}

/// Lists a secret's activity, newest first: creates, reads, refused reads, rotates,
/// renames and deletes, with who did each.
///
/// Readable only by the secret's owners (Maintain) and people an owner granted See
/// activity (Audit). Pass the previous page's `next_cursor` as `cursor`; `limit` is
/// clamped to between 1 and [`MAX_ACTIVITY_PAGE`].
///
/// # Errors
///
/// [`NeutrinoError::Validation`] for a blank id or a malformed cursor,
/// [`NeutrinoError::AccessDenied`] without Maintain or Audit, and
/// [`NeutrinoError::Service`] when the read fails.
pub async fn list_secret_activity(
    v: &Valence,
    secret_id: &str,
    filter: ActivityFilter,
    cursor: Option<String>,
    limit: u32,
) -> NeutrinoResult<Page<SecretActivityRow>> {
    let sid = canonical_secret_id(secret_id)?;
    let after = cursor.as_deref().map(decode_cursor).transpose()?;
    let may_read = actor_can_secret(v, &sid, ResourceAction::Maintain).await?
        || actor_can_secret(v, &sid, ResourceAction::Audit).await?;
    if !may_read {
        return Err(NeutrinoError::access_denied("see this secret's activity"));
    }
    let events = NeutrinoSecretAuditEvent::query(v, valence::use_!(r"When a secret's owner, or someone they let **see activity**, opens the secret's **activity**, we list **who read, tried to read, rotated, renamed or deleted it, and when**, so they can check who reached it."))
        .where_secret_id(StringPredicate::Equals(sid.clone()))
        .await
        .map_err(|e| NeutrinoError::service("list_secret_activity", e))?;
    let positions = chain_positions(&events);
    let mut rows: Vec<(u64, SecretActivityRow)> = Vec::new();
    for e in events {
        let Some(action) = activity_action(e.action(), e.outcome()) else {
            continue;
        };
        if filter.reads_only
            && !matches!(
                action,
                SecretActivityAction::Read | SecretActivityAction::ReadRefused
            )
        {
            continue;
        }
        let seq = e
            .id()
            .and_then(|r| positions.get(r.id().to_string().as_str()))
            .copied()
            .unwrap_or(0);
        let outcome = if action == SecretActivityAction::ReadRefused {
            Outcome::Refused {
                reason: refusal_reason(e.error_message()),
            }
        } else {
            Outcome::Done
        };
        let version = match *e.version_num() {
            n if n > 0 => Some(version_u32(n)?),
            _ => None,
        };
        let renamed = (action == SecretActivityAction::Renamed)
            .then(|| rename_detail(e.detail()))
            .flatten();
        rows.push((
            seq,
            SecretActivityRow {
                at: *e.ts(),
                actor: display_actor(e.actor()),
                action,
                version,
                outcome,
                renamed,
            },
        ));
    }
    Ok(page_rows(rows, after, limit))
}

/// Sort newest first (same-second ties by chain position), skip through `after`, take
/// `limit`.
fn page_rows(
    mut rows: Vec<(u64, SecretActivityRow)>,
    after: Option<(i64, u64)>,
    limit: u32,
) -> Page<SecretActivityRow> {
    rows.sort_by(|(sa, a), (sb, b)| b.at.cmp(&a.at).then_with(|| sb.cmp(sa)));
    let limit = usize::try_from(limit.clamp(1, MAX_ACTIVITY_PAGE)).unwrap_or(1);
    let start = after.map_or(0, |key| {
        rows.iter()
            .position(|(seq, r)| (r.at.timestamp(), *seq) < key)
            .unwrap_or(rows.len())
    });
    let remaining = rows.len().saturating_sub(start);
    let page: Vec<(u64, SecretActivityRow)> = rows.into_iter().skip(start).take(limit).collect();
    let next_cursor = (remaining > limit)
        .then(|| page.last().map(|(seq, r)| encode_cursor(r.at, *seq)))
        .flatten();
    Page {
        items: page.into_iter().map(|(_, r)| r).collect(),
        next_cursor,
    }
}

/// The actions [`SecretAbilities`] reports, in field order.
const ABILITY_ACTIONS: [ResourceAction; 6] = [
    ResourceAction::View,
    ResourceAction::Reveal,
    ResourceAction::Edit,
    ResourceAction::Delete,
    ResourceAction::Maintain,
    ResourceAction::Audit,
];

/// Which actions the caller holds on one secret, for the secret page's buttons.
///
/// # Errors
///
/// [`NeutrinoError::Validation`] for a blank id and [`NeutrinoError::Service`] when a
/// Gauge check fails.
pub async fn secret_abilities(v: &Valence, secret_id: &str) -> NeutrinoResult<SecretAbilities> {
    let sid = canonical_secret_id(secret_id)?;
    let mut abilities = SecretAbilities::default();
    for action in ABILITY_ACTIONS {
        abilities.set(action, actor_can_secret(v, &sid, action).await?);
    }
    Ok(abilities)
}

/// [`secret_abilities`] for every secret the caller can list, keyed by secret id.
///
/// Walks the caller's grants once per action across all secrets rather than once per
/// secret per action. System and Super User hold every action, as [`secret_abilities`]
/// reports for them.
///
/// # Errors
///
/// [`NeutrinoError::Service`] when the list or a Gauge walk fails.
pub async fn list_secret_abilities(
    v: &Valence,
) -> NeutrinoResult<HashMap<String, SecretAbilities>> {
    let ids: Vec<String> = list_secrets(v, None)
        .await?
        .into_iter()
        .map(|s| s.id)
        .filter(|id| !id.is_empty())
        .collect();
    let everything = v.actor().is_system()
        || gauge::super_user::actor_is_super_user(v)
            .await
            .map_err(|e| NeutrinoError::service("list_secret_abilities", e))?;
    let mut out: HashMap<String, SecretAbilities> = ids
        .iter()
        .map(|id| {
            let abilities = if everything {
                SecretAbilities::ALL
            } else {
                SecretAbilities::default()
            };
            (id.clone(), abilities)
        })
        .collect();
    if everything {
        return Ok(out);
    }
    for action in ABILITY_ACTIONS {
        let held = actor_resource_ids_with_any(v, NEUTRINO_SECRET, &[action])
            .await
            .map_err(|e| NeutrinoError::service("list_secret_abilities", e))?;
        for id in held {
            if let Some(abilities) = out.get_mut(&id) {
                abilities.set(action, true);
            }
        }
    }
    Ok(out)
}

/// Changes a secret's name and kind. Its scope path and id never change.
///
/// Needs Edit. Validates like create and appends a `Renamed` activity row with the old and
/// new name. When the caller owns the secret (Maintain) it re-ensures the Gauge bundle with
/// the new name through [`ensure_secret_permission_bundle`]; Gauge keeps the labels of rows
/// that already exist, so access screens show the old name until Gauge's ensure learns to
/// rewrite them. Renaming to the current name and kind changes nothing.
///
/// # Errors
///
/// [`NeutrinoError::Validation`] for a blank id, name or kind,
/// [`NeutrinoError::AccessDenied`] without Edit, [`NeutrinoError::NotFound`] when the secret
/// is gone, and [`NeutrinoError::Service`] when a write or the audit append fails.
pub async fn rename_secret(
    v: &Valence,
    secret_id: &str,
    name: &str,
    kind: &str,
) -> NeutrinoResult<()> {
    let sid = canonical_secret_id(&require_secret_id(secret_id)?)?;
    let name = require_trimmed("Name", name)?;
    let kind = require_trimmed("Kind", kind)?;
    ensure_actor_can_secret(v, &sid, ResourceAction::Edit).await?;
    let secret = NeutrinoSecret::get(&sid, v, valence::use_!(r"When someone **renames a secret**, we load its **name, kind and current version**—not the secret itself—so the change and its activity row record the old name."))
        .await
        .map_err(|e| NeutrinoError::service("rename_secret", e))?
        .ok_or_else(|| NeutrinoError::not_found(&sid))?;
    let old_name = secret.name().clone();
    if old_name == name && *secret.kind() == kind {
        return Ok(());
    }
    let version = *secret.current_version();
    let update = secret
        .get_mutable(v, valence::use_!(r"When someone **renames a secret**, we save its **new name and kind**; its scope path and id stay as they were."))
        .set_name(name.clone())
        .map_err(|e| NeutrinoError::service("rename_secret", e))?
        .set_kind(kind)
        .map_err(|e| NeutrinoError::service("rename_secret", e))?
        .set_updated_at(Utc::now())
        .map_err(|e| NeutrinoError::service("rename_secret", e))?;
    // Same owner re-assert as rotate: keeps SQLite's Json handling stable, and leaves the
    // field as stored when this handle cannot read it.
    let update = match secret.owner_subject_json() {
        Some(owner) => update
            .set_owner_subject_json(normalize_owner_subject_value(owner.clone()))
            .map_err(|e| NeutrinoError::service("rename_secret", e))?,
        None => update,
    };
    update
        .commit()
        .await
        .map_err(|e| NeutrinoError::service("rename_secret", e))?;

    let actor = RequestActor::from_valence(v)
        .map(|a| a.label())
        .unwrap_or_else(|| audit_actor_from_valence(v));
    if actor_can_secret(v, &sid, ResourceAction::Maintain).await? && !v.actor().is_system() {
        ensure_secret_permission_bundle(v, &sid, &name, &actor).await?;
    }
    let detail = serde_json::to_value(RenameDetail {
        from: old_name,
        to: name,
    })
    .map_err(|e| NeutrinoError::service("rename_secret", e))?;
    append_valence_audit_event_with_detail(v, &actor, "rename", &sid, version, detail).await
}

/// Convenience: build a [`ValenceSealedStore`] from an owned [`Valence`] (no
/// request-actor audit override).
#[must_use]
pub fn store_from_valence(valence: Valence) -> ValenceSealedStore {
    ValenceSealedStore {
        valence: Arc::new(valence),
        request_actor: None,
    }
}

/// Build a store that uses system/ORM Valence but acts and attributes audit rows as
/// `request_actor`. Derive a user actor from the authenticated session with
/// [`RequestActor::from_valence`].
#[must_use]
pub fn store_from_valence_for_request(
    valence: Valence,
    request_actor: RequestActor,
) -> ValenceSealedStore {
    ValenceSealedStore {
        valence: Arc::new(valence),
        request_actor: Some(request_actor),
    }
}

#[cfg(test)]
mod validation_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::{
        require_new_plaintext, require_plaintext, require_secret_id, require_trimmed,
        RevealedVaultSecret,
    };

    #[test]
    fn create_fields_reject_blank_sad() {
        assert!(require_trimmed("Name", "  ").is_err());
        assert!(require_trimmed("Scope path", "").is_err());
        assert!(require_trimmed("Kind", "\t").is_err());
        let err = require_trimmed("Name", "").unwrap_err().to_string();
        assert!(err.contains("Name is required"));
    }

    #[test]
    fn plaintext_reject_empty_sad() {
        let err = require_plaintext(String::new()).unwrap_err().to_string();
        assert!(err.contains("Plaintext is required"));
        // Never embed caller-supplied secret material in the error.
        assert!(!err.contains("hunter2"));
    }

    #[test]
    fn rotate_plaintext_reject_empty_sad() {
        let err = require_new_plaintext(String::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("New plaintext is required"));
    }

    #[test]
    fn secret_id_reject_blank_sad() {
        let err = require_secret_id("   ").unwrap_err().to_string();
        assert!(err.contains("Secret id is required"));
    }

    #[test]
    fn trimmed_fields_accepted_happy_path() {
        assert_eq!(require_trimmed("Name", "  smtp  ").unwrap(), "smtp");
        assert_eq!(require_plaintext("ok".into()).unwrap(), b"ok".to_vec());
        assert_eq!(require_secret_id("abc").unwrap(), "abc");
    }

    #[test]
    fn revealed_vault_secret_debug_redacts_plaintext() {
        let secret = RevealedVaultSecret {
            plaintext_b64: "c2VjcmV0".into(),
        };
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("c2VjcmV0"));
        assert!(dbg.contains("REDACTED"));
    }
}

#[cfg(test)]
mod secret_page_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use chrono::{TimeZone, Utc};

    use super::{
        activity_action, decode_cursor, display_actor, encode_cursor, page_rows, refusal_reason,
        rename_detail, Outcome, RefusalReason, RenameDetail, SecretAbilities, SecretActivityAction,
        SecretActivityRow, MAX_ACTIVITY_PAGE,
    };
    use crate::generated::NeutrinoSecretAuditEventOutcome as O;
    use gauge::resource_permissions::ResourceAction;

    fn row(secs: i64) -> SecretActivityRow {
        SecretActivityRow {
            at: Utc.timestamp_opt(secs, 0).unwrap(),
            actor: "alice".into(),
            action: SecretActivityAction::Read,
            version: Some(1),
            outcome: Outcome::Done,
            renamed: None,
        }
    }

    #[test]
    fn activity_action_maps_stored_rows_happy_path() {
        assert_eq!(
            activity_action("put", &O::Ok),
            Some(SecretActivityAction::Created)
        );
        assert_eq!(
            activity_action("get", &O::Ok),
            Some(SecretActivityAction::Read)
        );
        assert_eq!(
            activity_action("lease", &O::Ok),
            Some(SecretActivityAction::Read)
        );
        assert_eq!(
            activity_action("reveal", &O::Denied),
            Some(SecretActivityAction::ReadRefused)
        );
        assert_eq!(
            activity_action("rotate", &O::Ok),
            Some(SecretActivityAction::Rotated)
        );
        assert_eq!(
            activity_action("rename", &O::Ok),
            Some(SecretActivityAction::Renamed)
        );
        assert_eq!(
            activity_action("delete", &O::Ok),
            Some(SecretActivityAction::Deleted)
        );
    }

    #[test]
    fn activity_action_hides_failures_and_grace_sad() {
        assert_eq!(activity_action("get", &O::Error), None);
        assert_eq!(activity_action("extend_grace", &O::Ok), None);
        assert_eq!(activity_action("rotate", &O::Denied), None);
    }

    #[test]
    fn refusal_reason_reads_tokens() {
        assert_eq!(refusal_reason("no_access"), RefusalReason::NoAccess);
        assert_eq!(refusal_reason("code_reused"), RefusalReason::CodeReused);
        assert_eq!(refusal_reason("code_wrong"), RefusalReason::CodeWrong);
        assert_eq!(
            refusal_reason("secret version 1 is archived"),
            RefusalReason::Other
        );
    }

    #[test]
    fn display_actor_strips_user_prefix_only() {
        assert_eq!(display_actor("user:alice"), "alice");
        assert_eq!(display_actor("service:svc:billing"), "service:svc:billing");
        assert_eq!(display_actor("system"), "system");
    }

    #[test]
    fn rename_detail_round_trips_and_ignores_null() {
        let detail = serde_json::json!({"from": "old", "to": "new"});
        assert_eq!(
            rename_detail(&detail),
            Some(RenameDetail {
                from: "old".into(),
                to: "new".into()
            })
        );
        assert_eq!(rename_detail(&serde_json::Value::Null), None);
        assert_eq!(rename_detail(&serde_json::json!({})), None);
    }

    #[test]
    fn cursor_round_trips_and_rejects_garbage_sad() {
        let at = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
        let c = encode_cursor(at, 7);
        assert_eq!(decode_cursor(&c).unwrap(), (1_700_000_000, 7));
        assert!(decode_cursor("nope").is_err());
        assert!(decode_cursor("x|3").is_err());
        assert!(decode_cursor("12|").is_err());
        assert!(decode_cursor("12|abc").is_err());
    }

    #[test]
    fn page_rows_walks_newest_first_happy_path() {
        let rows: Vec<_> = (1_i64..=5).map(|i| (i.unsigned_abs(), row(i))).collect();
        let first = page_rows(rows.clone(), None, 2);
        let secs: Vec<i64> = first.items.iter().map(|r| r.at.timestamp()).collect();
        assert_eq!(secs, vec![5, 4]);
        let after = decode_cursor(first.next_cursor.as_deref().unwrap()).unwrap();
        let second = page_rows(rows.clone(), Some(after), 2);
        let secs: Vec<i64> = second.items.iter().map(|r| r.at.timestamp()).collect();
        assert_eq!(secs, vec![3, 2]);
        let after = decode_cursor(second.next_cursor.as_deref().unwrap()).unwrap();
        let last = page_rows(rows, Some(after), 2);
        assert_eq!(last.items.len(), 1);
        assert_eq!(last.next_cursor, None);
    }

    #[test]
    fn page_rows_breaks_same_second_ties_by_chain_position() {
        let mut created = row(7);
        created.action = SecretActivityAction::Created;
        let mut renamed = row(7);
        renamed.action = SecretActivityAction::Renamed;
        let rows = vec![(2, renamed), (1, created)];
        let first = page_rows(rows.clone(), None, 1);
        assert_eq!(first.items[0].action, SecretActivityAction::Renamed);
        let after = decode_cursor(first.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(after.1, 2);
        let second = page_rows(rows, Some(after), 1);
        assert_eq!(second.items[0].action, SecretActivityAction::Created);
        assert_eq!(second.next_cursor, None);
    }

    #[test]
    fn page_rows_clamps_limit() {
        let rows: Vec<_> = (0_i64..300).map(|i| (i.unsigned_abs(), row(i))).collect();
        assert_eq!(page_rows(rows.clone(), None, 0).items.len(), 1);
        assert_eq!(
            page_rows(rows, None, 10_000).items.len(),
            MAX_ACTIVITY_PAGE as usize
        );
    }

    #[test]
    fn abilities_set_matches_fields() {
        let mut a = SecretAbilities::default();
        a.set(ResourceAction::Audit, true);
        a.set(ResourceAction::View, true);
        assert!(a.audit && a.view && !a.reveal && !a.edit && !a.delete && !a.maintain);
    }
}
