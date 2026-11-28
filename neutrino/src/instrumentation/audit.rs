//! Append tamper-evident Valence audit events for Neutrino secret operations.

use chrono::{DateTime, SubsecRound, Utc};
use valence::{Model, RecordId, StringPredicate, Valence};

use crate::audit::hash_event;
use crate::error::{NeutrinoError, NeutrinoResult};
use crate::generated::{
    NeutrinoSecretAuditEvent, NeutrinoSecretAuditEventOutcome, NeutrinoSecretAuditHead,
};

#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(debug_assertions)]
static AUDIT_APPEND_FAIL_FOR_TESTS: AtomicBool = AtomicBool::new(false);

/// Force [`append_valence_audit_event`] to fail (integration tests only).
#[doc(hidden)]
#[cfg(debug_assertions)]
pub fn set_audit_append_fail_for_tests(fail: bool) {
    AUDIT_APPEND_FAIL_FOR_TESTS.store(fail, Ordering::SeqCst);
}

/// No-op in release builds (test hook is debug-only).
#[doc(hidden)]
#[cfg(not(debug_assertions))]
#[allow(clippy::missing_const_for_fn)]
pub fn set_audit_append_fail_for_tests(_fail: bool) {}

fn audit_outcome(outcome: &str) -> NeutrinoSecretAuditEventOutcome {
    match outcome {
        "ok" => NeutrinoSecretAuditEventOutcome::Ok,
        "denied" => NeutrinoSecretAuditEventOutcome::Denied,
        _ => NeutrinoSecretAuditEventOutcome::Error,
    }
}

/// Chain head from the audit rows themselves. Only callers who can read every row of the
/// secret (System at boot, owners, See activity holders) get the true head this way, so it
/// runs only to seed [`NeutrinoSecretAuditHead`] and for secrets that have no head row yet.
async fn scan_audit_head(v: &Valence, secret_id: &str) -> NeutrinoResult<String> {
    let rows = NeutrinoSecretAuditEvent::query(v, valence::use_!(r"In **instrumentation**, we **list Neutrino Secret Audit Event** so the product can show or process the matching set for this workflow. Callers allowed for **instrumentation** use the list; it is not a public dump of every field to anonymous visitors."))
        .where_secret_id(StringPredicate::Equals(secret_id.to_string()))
        .await
        .map_err(|e| NeutrinoError::service("audit_query", e))?;
    // The head is the event no other event names as its predecessor. Timestamps cannot pick it:
    // SQLite keeps whole seconds, so two events in one second tie.
    let mut entries: Vec<(DateTime<Utc>, String)> = Vec::new();
    let mut referenced: std::collections::HashSet<String> = std::collections::HashSet::new();
    for r in rows {
        let id = r.id().map(|rid| rid.to_string()).unwrap_or_default();
        if id.is_empty() {
            continue;
        }
        referenced.insert(crate::audit::prev_ref(r.prev_event_hash()).to_string());
        entries.push((*r.ts(), id));
    }
    let mut heads: Vec<(DateTime<Utc>, String)> = entries
        .into_iter()
        .filter(|(_, id)| !referenced.contains(crate::audit::prev_ref(id.as_str())))
        .collect();
    heads.sort_by_key(|(t, _)| *t);
    Ok(heads
        .pop()
        .map(|(_, id)| id)
        .unwrap_or_else(|| GENESIS.to_string()))
}

const GENESIS: &str = "genesis";

/// `detail` for events that carry none. An empty object, because SQLite stores the column
/// NOT NULL on tables it creates (rows written before the column existed read back null).
fn no_detail() -> serde_json::Value {
    serde_json::json!({})
}

/// Stored chain head for `secret_id`, readable by anyone who may append to the chain.
async fn stored_audit_head(v: &Valence, secret_id: &str) -> NeutrinoResult<Option<String>> {
    let row = NeutrinoSecretAuditHead::get(secret_id, v, valence::use_!(r"Before **Neutrino appends an audit event** for a secret, we **load the secret's latest event id** so the new event links to it and the tamper-evident chain stays one line. Only the vault's append path reads it."))
        .await
        .map_err(|e| NeutrinoError::service("audit_head", e))?;
    Ok(row.map(|r| r.head().clone()))
}

/// The id the next event links to.
///
/// Read from the head row the append path itself writes, so it does not depend on whether
/// the caller may read the audit rows (an Edit-only rotate must not restart at `genesis`).
async fn last_audit_hash_for_secret(v: &Valence, secret_id: &str) -> NeutrinoResult<String> {
    match stored_audit_head(v, secret_id).await? {
        Some(head) => Ok(head),
        None => scan_audit_head(v, secret_id).await,
    }
}

async fn write_audit_head(v: &Valence, secret_id: &str, head: String) -> NeutrinoResult<()> {
    let row = NeutrinoSecretAuditHead::new(secret_id.to_string(), head, Utc::now())
        .map_err(|e| NeutrinoError::service("audit_head", e))?;
    NeutrinoSecretAuditHead::upsert(secret_id, row, v, valence::use_!(r"After **Neutrino appends an audit event** for a secret, we **save that event's id as the secret's latest** so the next event links to it and the tamper-evident chain stays one line. Only the vault's append path writes it."))
        .await
        .map_err(|e| NeutrinoError::service("audit_head", e))?;
    Ok(())
}

/// Seed the head row from the existing audit rows when the secret has none.
///
/// Boot backfill and vault import call this with the handle that can read the whole chain.
pub async fn backfill_audit_head(v: &Valence, secret_id: &str) -> NeutrinoResult<()> {
    if stored_audit_head(v, secret_id).await?.is_some() {
        return Ok(());
    }
    let head = scan_audit_head(v, secret_id).await?;
    if head == GENESIS {
        return Ok(());
    }
    write_audit_head(v, secret_id, head).await
}

/// Remove the head row for a secret whose audit rows are being removed (vault transfer).
pub async fn delete_audit_head(v: &Valence, secret_id: &str) -> NeutrinoResult<()> {
    NeutrinoSecretAuditHead::delete_now(secret_id, v, valence::use_!(r"When an operator **finishes moving the Neutrino vault**, we delete the old host's **latest audit event id** for each secret so no copy stays behind."))
        .await
        .map_err(|e| NeutrinoError::service("audit_head", e))?;
    Ok(())
}

async fn append_audit_row(
    valence: &Valence,
    actor: &str,
    action: &str,
    secret_id: &str,
    version: i64,
    outcome: &str,
    error_message: &str,
    detail: serde_json::Value,
) -> NeutrinoResult<()> {
    #[cfg(debug_assertions)]
    if AUDIT_APPEND_FAIL_FOR_TESTS.load(Ordering::SeqCst) {
        return Err(NeutrinoError::service(
            "audit_append",
            anyhow::anyhow!("audit append disabled for test"),
        ));
    }
    let prev = last_audit_hash_for_secret(valence, secret_id).await?;
    // Whole seconds: the stored value must equal the hashed one on every backend.
    let ts = Utc::now().trunc_subsecs(0);
    let ev_hash = hash_event(
        prev.as_str(),
        actor,
        action,
        secret_id,
        version,
        outcome,
        ts.to_rfc3339().as_str(),
    );
    let parent_secret_rid = RecordId::new("neutrino_secret", secret_id);
    let ev = NeutrinoSecretAuditEvent::new(
        prev,
        actor.to_string(),
        action.to_string(),
        secret_id.to_string(),
        Some(parent_secret_rid),
        version,
        audit_outcome(outcome),
        error_message.to_string(),
        ts,
        detail,
    )
    .map_err(|e| NeutrinoError::service("audit_append", e))?;
    NeutrinoSecretAuditEvent::upsert(ev_hash.as_str(), ev, valence, valence::use_!(r"When **instrumentation** needs to persist work, we **save Neutrino Secret Audit Event** so the next step in that feature can continue with the latest values. People and services allowed for **instrumentation** use this data for that workflow—not as a general export of unrelated personal fields."))
        .await
        .map_err(|e| NeutrinoError::service("audit_append", e))?;
    let head = RecordId::new("neutrino_secret_audit_event", ev_hash.as_str()).to_string();
    write_audit_head(valence, secret_id, head).await
}

/// Append one chained audit row (put/get/reveal/rotate/delete) under the caller's Valence.
///
/// The caller needs some action on the secret (the audit schema's create rule), or System.
/// The chain head comes from the head row the append itself writes, so the caller does not
/// need to read the audit rows. Denied reads use [`append_denial_audit_event`].
///
/// # Errors
///
/// Returns [`NeutrinoError::Service`] when the head read or either write fails.
pub async fn append_valence_audit_event(
    valence: &Valence,
    actor: &str,
    action: &str,
    secret_id: &str,
    version: i64,
    outcome: &str,
    error_message: &str,
) -> NeutrinoResult<()> {
    append_audit_row(
        valence,
        actor,
        action,
        secret_id,
        version,
        outcome,
        error_message,
        no_detail(),
    )
    .await
}

/// Append one chained audit row carrying `detail` (outside the hash), such as a rename's
/// old and new names. Same access rule as [`append_valence_audit_event`].
pub async fn append_valence_audit_event_with_detail(
    valence: &Valence,
    actor: &str,
    action: &str,
    secret_id: &str,
    version: i64,
    detail: serde_json::Value,
) -> NeutrinoResult<()> {
    append_audit_row(valence, actor, action, secret_id, version, "ok", "", detail).await
}

/// Append a denial audit row under the caller's own Valence.
///
/// The audit schema lets anyone holding an action on the secret append, so a View-only
/// reader's refused reveal records its denial under their session; nothing elevates. A
/// caller with no action on the secret at all cannot append, and the vault logs that instead.
///
/// # Errors
///
/// Returns [`NeutrinoError::Service`] when the head read or either write fails.
pub async fn append_denial_audit_event(
    valence: &Valence,
    actor: &str,
    action: &str,
    secret_id: &str,
    version: i64,
    error_message: &str,
) -> NeutrinoResult<()> {
    append_audit_row(
        valence,
        actor,
        action,
        secret_id,
        version,
        "denied",
        error_message,
        no_detail(),
    )
    .await
}
