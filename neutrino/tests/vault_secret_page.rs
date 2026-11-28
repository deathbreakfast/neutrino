//! Secret page reads on the session actor: versions, owner-only activity, abilities, rename,
//! refused-reveal records and one audit chain for callers who cannot read activity.
//!
//! Every vault call runs on a session-user Valence, as the app does; System only seeds fixtures
//! and reads the raw chain back.
//!
//! Run: `cargo test -p neutrino --features rbac-tests --test vault_secret_page`

#![cfg(feature = "rbac-tests")]
#![allow(missing_docs)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod gauge_test_wiring;
mod tolerant_mem;

use std::collections::HashSet;
use std::sync::Arc;

use gauge::resource_permissions::{permission_record_id, ResourceAction, ResourceKind};
use neutrino::audit::{verify_audit_chain, AuditChainLink};
use neutrino::generated::{
    NeutrinoSecretAuditEvent, NeutrinoSecretAuditEventOutcome, NeutrinoSecretAuditHead,
    NeutrinoSecretVersionMeta,
};
use neutrino::vault::{
    create_vault_secret, delete_vault_secret, list_secret_abilities, list_secret_activity,
    list_secret_versions, list_vault_secrets, rename_secret, reveal_vault_secret,
    rotate_vault_secret, secret_abilities, store_from_valence_for_request, ActivityFilter, Outcome,
    RefusalReason, RenameDetail, SecretActivityAction,
};
use neutrino::{actor_can_secret, prepare_existing_secrets, NeutrinoError, RequestActor};
use valence::{
    register_backend_logical_names, router_key, Actor, DatabaseBackend, DatabaseRouter, Model,
    RegisterBackendLogicalNamesOptions, StringPredicate, Valence, MEM_ENGINE_ID, SQLITE_ENGINE_ID,
};

use gauge_test_wiring::{add_user_to_creators_group, seed_user, wire_neutrino_gauge_groups};

fn prepare_test_env() {
    valence::deletion::register_noop_deletion_dispatcher_for_tests();
    valence::clear_for_test();
    unsafe {
        std::env::set_var("NEUTRINO_MASTER_KEY", "0".repeat(64));
        std::env::set_var("VALENCE_OWNERSHIP_UNIFIED_FETCH", "0");
    }
}

/// Test harness seed under System: one backend per logical, Gauge catalog wired.
async fn system_valence() -> Valence {
    prepare_test_env();
    let default: Arc<dyn DatabaseBackend> = Arc::new(tolerant_mem::TolerantMemBackend::new());
    let gauge: Arc<dyn DatabaseBackend> = Arc::new(valence::InMemoryBackend::new());
    let neutrino: Arc<dyn DatabaseBackend> = Arc::new(valence::InMemoryBackend::new());
    let mut router = DatabaseRouter::new();
    register_backend_logical_names(
        &mut router,
        Arc::clone(&default),
        &["default"],
        RegisterBackendLogicalNamesOptions {
            register_alias_engine_id: Some(SQLITE_ENGINE_ID),
        },
    );
    gauge::embedded_surreal::register_storage(&mut router, gauge);
    neutrino::embedded_surreal::register_storage(&mut router, neutrino);
    let system = Valence::builder()
        .database_router(Arc::new(router))
        .default_backend_key(router_key("default", MEM_ENGINE_ID))
        .with_actor(Actor::System {
            operation: "vault_secret_page".to_string(),
        })
        .build()
        .expect("valence");
    wire_neutrino_gauge_groups(&system).await;
    system
}

/// The session Valence the app's server fns hold for `user_id`.
fn session(system: &Valence, user_id: &str) -> Valence {
    system.with_actor(Actor::User {
        user_id: user_id.to_string(),
    })
}

fn session_store(session_v: &Valence) -> neutrino::ValenceSealedStore {
    let actor = RequestActor::from_valence(session_v).expect("user actor");
    store_from_valence_for_request(session_v.clone(), actor)
}

/// Owner creates a secret through their own session.
async fn create_as_owner(system: &Valence, owner: &str, name: &str) -> String {
    seed_user(owner, &format!("{owner}@example.test"), system).await;
    add_user_to_creators_group(owner, system).await;
    let store = session_store(&session(system, owner));
    create_vault_secret(
        &store,
        name.into(),
        format!("/scope/{name}"),
        "password".into(),
        "pt-v1".into(),
        format!("user:{owner}"),
    )
    .await
    .expect("owner create on session")
    .id
}

/// Test fixture: grant one per-secret action directly to `user_id`.
async fn grant(system: &Valence, secret_id: &str, action: ResourceAction, user_id: &str) {
    let perm_id = permission_record_id(ResourceKind::NeutrinoSecret, secret_id, action);
    let permission = gauge::generated::Permission::get(&perm_id, system, valence::use_!(r"**Test:** Fixture **Permission** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("get permission")
        .unwrap_or_else(|| panic!("permission {perm_id} must exist after bundle ensure"));
    let user = lepton::generated::User::get(user_id, system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("get user")
        .expect("user row");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{user_id}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("user id").clone(),
            user_id.to_string(),
        )
        .expect("principal"),
        system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await
    .expect("upsert principal");
    permission
        .relate_to_allowed_principal_record(principal.id().expect("principal id"), system, valence::use_!(r"**Test:** When Gauge **grants a permission to a principal**, we **write the allowed-principal edge** so later checks know who may act. Operators and tests see that membership on the permission."))
        .await
        .expect("grant action");
}

async fn grantee(
    system: &Valence,
    secret_id: &str,
    user_id: &str,
    actions: &[ResourceAction],
) -> Valence {
    seed_user(user_id, &format!("{user_id}@example.test"), system).await;
    for action in actions {
        grant(system, secret_id, *action, user_id).await;
    }
    session(system, user_id)
}

/// Every audit row of the secret, read back as System, ordered along the chain.
///
/// Panics on a fork (two rows naming one predecessor) or an orphan.
async fn chain_links(system: &Valence, secret_id: &str) -> Vec<AuditChainLink> {
    let rows = NeutrinoSecretAuditEvent::query(system, valence::use_!(r"**Test:** Fixture **Neutrino Secret Audit Event** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .where_secret_id(StringPredicate::Equals(secret_id.to_string()))
        .await
        .expect("audit rows");
    let mut links: Vec<AuditChainLink> = rows
        .into_iter()
        .map(|r| AuditChainLink {
            event_id: r.id().expect("event id").id().to_string(),
            prev_event_hash: r.prev_event_hash().clone(),
            actor: r.actor().clone(),
            action: r.action().clone(),
            secret_id: r.secret_id().clone(),
            version: *r.version_num(),
            outcome: match r.outcome() {
                NeutrinoSecretAuditEventOutcome::Ok => "ok",
                NeutrinoSecretAuditEventOutcome::Denied => "denied",
                NeutrinoSecretAuditEventOutcome::Error => "error",
            }
            .to_string(),
            ts_rfc3339: r.ts().to_rfc3339(),
        })
        .collect();
    let total = links.len();
    let bare = |p: &str| {
        p.strip_prefix("neutrino_secret_audit_event:")
            .unwrap_or(p)
            .to_string()
    };
    let mut ordered = Vec::with_capacity(total);
    let mut prev = "genesis".to_string();
    while let Some(pos) = links.iter().position(|l| bare(&l.prev_event_hash) == prev) {
        let link = links.remove(pos);
        assert!(
            !links.iter().any(|l| bare(&l.prev_event_hash) == prev),
            "fork: two events follow {prev}"
        );
        prev.clone_from(&link.event_id);
        ordered.push(link);
    }
    assert!(links.is_empty(), "orphaned events off the chain: {links:?}");
    assert_eq!(ordered.len(), total);
    ordered
}

async fn assert_one_chain(system: &Valence, secret_id: &str) -> Vec<AuditChainLink> {
    let links = chain_links(system, secret_id).await;
    verify_audit_chain(&links).expect("chain verifies");
    let head = NeutrinoSecretAuditHead::get(secret_id, system, valence::use_!(r"**Test:** Fixture **Neutrino Secret Audit Head** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("head read")
        .expect("head row");
    let last = links.last().expect("at least one event");
    assert!(
        head.head().ends_with(last.event_id.as_str()),
        "head {} must name the last event {}",
        head.head(),
        last.event_id
    );
    links
}

#[tokio::test]
async fn versions_list_for_rotated_secret_has_no_values_happy_path() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_ver", "versions").await;
    let owner_store = session_store(&session(&system, "owner_ver"));
    rotate_vault_secret(&owner_store, sid.clone(), "pt-v2".into(), "user:owner_ver")
        .await
        .expect("owner rotate");

    let viewer = grantee(&system, &sid, "viewer_ver", &[ResourceAction::View]).await;
    let rows = list_secret_versions(&viewer, &sid)
        .await
        .expect("View is enough for version history");
    assert_eq!(
        rows.iter().map(|r| r.version).collect::<Vec<_>>(),
        vec![2, 1]
    );
    assert!(rows[0].current && !rows[1].current);
    assert!(rows.iter().all(|r| r.stored_by == "owner_ver"));

    let json = serde_json::to_string(&rows).expect("serialize");
    for leak in ["pt-v1", "pt-v2", "cHQtdjE", "cHQtdjI", "sealed", "nonce"] {
        assert!(
            !json.contains(leak),
            "version rows must carry no value: {json}"
        );
    }
}

#[tokio::test]
async fn versions_list_refused_without_view_sad() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_nov", "noview").await;
    seed_user("stranger_nov", "stranger_nov@example.test", &system).await;
    let err = list_secret_versions(&session(&system, "stranger_nov"), &sid)
        .await
        .expect_err("no View, no history");
    assert!(
        matches!(err, NeutrinoError::AccessDenied { .. }),
        "got {err:?}"
    );
}

#[tokio::test]
async fn activity_readable_by_owner_and_audit_grantee_happy_path() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_act", "activity").await;
    let owner = session(&system, "owner_act");
    reveal_vault_secret(&session_store(&owner), sid.clone())
        .await
        .expect("owner reveal");

    let page = list_secret_activity(&owner, &sid, ActivityFilter::default(), None, 50)
        .await
        .expect("owner reads activity");
    let actions: Vec<_> = page.items.iter().map(|r| r.action).collect();
    assert_eq!(
        actions,
        vec![SecretActivityAction::Read, SecretActivityAction::Created]
    );
    assert!(page.items.iter().all(|r| r.actor == "owner_act"));

    let auditor = grantee(&system, &sid, "auditor_act", &[ResourceAction::Audit]).await;
    let page = list_secret_activity(
        &auditor,
        &sid,
        ActivityFilter { reads_only: true },
        None,
        50,
    )
    .await
    .expect("See activity grant reads activity");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].action, SecretActivityAction::Read);
    assert_eq!(page.items[0].outcome, Outcome::Done);
    assert_eq!(page.next_cursor, None);

    // Audit alone gives no value and no history.
    assert!(reveal_vault_secret(&session_store(&auditor), sid.clone())
        .await
        .is_err());
}

#[tokio::test]
async fn activity_refused_for_view_only_principal_sad() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_vo", "viewonly").await;
    let viewer = grantee(
        &system,
        &sid,
        "viewer_vo",
        &[
            ResourceAction::View,
            ResourceAction::Reveal,
            ResourceAction::Edit,
        ],
    )
    .await;
    let err = list_secret_activity(&viewer, &sid, ActivityFilter::default(), None, 50)
        .await
        .expect_err("View/Reveal/Edit do not include activity");
    assert!(
        matches!(err, NeutrinoError::AccessDenied { .. }),
        "got {err:?}"
    );

    // The table's own read rule agrees: a direct query returns nothing for this caller.
    let rows = NeutrinoSecretAuditEvent::query(&viewer, valence::use_!(r"**Test:** Fixture **Neutrino Secret Audit Event** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .where_secret_id(StringPredicate::Equals(sid.clone()))
        .await
        .unwrap_or_default();
    assert!(
        rows.is_empty(),
        "audit rows leaked to a non-owner: {}",
        rows.len()
    );
}

#[tokio::test]
async fn view_only_refused_reveal_records_denial_sad() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_den", "denial").await;
    let viewer = grantee(&system, &sid, "viewer_den", &[ResourceAction::View]).await;

    let err = reveal_vault_secret(&session_store(&viewer), sid.clone())
        .await
        .expect_err("View-only must not reveal");
    assert!(
        matches!(err, NeutrinoError::AccessDenied { .. }),
        "got {err:?}"
    );

    let owner = session(&system, "owner_den");
    let page = list_secret_activity(&owner, &sid, ActivityFilter { reads_only: true }, None, 50)
        .await
        .expect("owner reads activity");
    let refused = page
        .items
        .iter()
        .find(|r| r.action == SecretActivityAction::ReadRefused)
        .expect("the refused reveal is on record");
    assert_eq!(refused.actor, "viewer_den");
    assert_eq!(
        refused.outcome,
        Outcome::Refused {
            reason: RefusalReason::NoAccess
        }
    );
    assert_eq!(refused.version, Some(1));
    assert_one_chain(&system, &sid).await;
}

#[tokio::test]
async fn edit_only_rename_keeps_one_chain_sad() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_eo", "editonly").await;
    let editor = grantee(&system, &sid, "editor_eo", &[ResourceAction::Edit]).await;

    rename_secret(&editor, &sid, "editonly-renamed", "password")
        .await
        .expect("Edit is enough to rename");
    let links = assert_one_chain(&system, &sid).await;
    assert_eq!(
        links.iter().map(|l| l.action.as_str()).collect::<Vec<_>>(),
        vec!["put", "rename"]
    );
}

#[tokio::test]
async fn rotate_without_activity_access_keeps_one_chain_sad() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_ro", "rotateonly").await;
    // Rotating reads the current version row, which needs Reveal; neither grant reads activity.
    let editor = grantee(
        &system,
        &sid,
        "editor_ro",
        &[ResourceAction::Edit, ResourceAction::Reveal],
    )
    .await;
    assert!(
        list_secret_activity(&editor, &sid, ActivityFilter::default(), None, 10)
            .await
            .is_err()
    );

    rotate_vault_secret(
        &session_store(&editor),
        sid.clone(),
        "pt-v2".into(),
        "user:editor_ro",
    )
    .await
    .expect("Edit + Reveal rotate");
    rotate_vault_secret(
        &session_store(&editor),
        sid.clone(),
        "pt-v3".into(),
        "user:editor_ro",
    )
    .await
    .expect("second rotate");
    let links = assert_one_chain(&system, &sid).await;
    assert_eq!(
        links.iter().map(|l| l.action.as_str()).collect::<Vec<_>>(),
        vec!["put", "rotate", "rotate"]
    );
}

#[tokio::test]
async fn existing_secret_gains_audit_after_boot_seeding_happy_path() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_boot", "preboot").await;
    let owner = session(&system, "owner_boot");

    // Make the secret look like one sealed before this release: no Audit permission, no
    // version history rows, no chain head.
    let audit_perm =
        permission_record_id(ResourceKind::NeutrinoSecret, &sid, ResourceAction::Audit);
    gauge::generated::Permission::delete_now(&audit_perm, &system, valence::use_!(r"**Test:** Fixture **Permission** delete for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("drop Audit permission");
    let metas = NeutrinoSecretVersionMeta::query(&system, valence::use_!(r"**Test:** Fixture **Neutrino Secret Version Meta** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("meta rows");
    for m in metas {
        let id = m.id().expect("meta id").id().to_string();
        NeutrinoSecretVersionMeta::delete_now(&id, &system, valence::use_!(r"**Test:** Fixture **Neutrino Secret Version Meta** delete for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await
            .expect("drop meta");
    }
    NeutrinoSecretAuditHead::delete_now(&sid, &system, valence::use_!(r"**Test:** Fixture **Neutrino Secret Audit Head** delete for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("drop head");
    assert!(!actor_can_secret(&owner, &sid, ResourceAction::Audit)
        .await
        .unwrap());
    assert!(list_secret_versions(&owner, &sid).await.unwrap().is_empty());

    prepare_existing_secrets(&system)
        .await
        .expect("boot seeding");

    assert!(actor_can_secret(&owner, &sid, ResourceAction::Audit)
        .await
        .unwrap());
    assert_eq!(list_secret_versions(&owner, &sid).await.unwrap().len(), 1);
    assert_one_chain(&system, &sid).await;
    // Idempotent.
    prepare_existing_secrets(&system).await.expect("second run");
    assert_eq!(list_secret_versions(&owner, &sid).await.unwrap().len(), 1);
}

#[tokio::test]
async fn rename_keeps_scope_path_and_appends_renamed_happy_path() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_ren", "smtp").await;
    let owner = session(&system, "owner_ren");

    rename_secret(&owner, &sid, "  SMTP relay ", "api_key")
        .await
        .expect("owner rename");
    let row = list_vault_secrets(&owner, None)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.id == sid)
        .expect("same id after rename");
    assert_eq!(row.name, "SMTP relay");
    assert_eq!(row.kind, "api_key");
    assert_eq!(row.scope_path, "/scope/smtp");

    let page = list_secret_activity(&owner, &sid, ActivityFilter::default(), None, 10)
        .await
        .unwrap();
    let renamed = &page.items[0];
    assert_eq!(renamed.action, SecretActivityAction::Renamed);
    assert_eq!(
        renamed.renamed,
        Some(RenameDetail {
            from: "smtp".into(),
            to: "SMTP relay".into()
        })
    );
    // Owner still holds every action on the re-ensured bundle.
    assert_eq!(
        secret_abilities(&owner, &sid).await.unwrap(),
        neutrino::SecretAbilities {
            view: true,
            reveal: true,
            edit: true,
            delete: true,
            maintain: true,
            audit: true,
        }
    );
}

#[tokio::test]
async fn rename_refused_for_view_only_and_blank_name_sad() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_rn2", "rn2").await;
    let viewer = grantee(&system, &sid, "viewer_rn2", &[ResourceAction::View]).await;
    let err = rename_secret(&viewer, &sid, "taken over", "password")
        .await
        .expect_err("View-only must not rename");
    assert!(
        matches!(err, NeutrinoError::AccessDenied { .. }),
        "got {err:?}"
    );

    let owner = session(&system, "owner_rn2");
    let err = rename_secret(&owner, &sid, "   ", "password")
        .await
        .expect_err("blank name");
    assert!(
        matches!(err, NeutrinoError::Validation { .. }),
        "got {err:?}"
    );
    let row = list_vault_secrets(&owner, None)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.id == sid)
        .unwrap();
    assert_eq!(row.name, "rn2");
}

#[tokio::test]
async fn list_secret_abilities_matches_secret_abilities_happy_path() {
    let system = system_valence().await;
    let a = create_as_owner(&system, "owner_ab", "ab_one").await;
    let b = create_as_owner(&system, "owner_ab", "ab_two").await;
    let c = create_as_owner(&system, "owner_ab2", "ab_three").await;
    let mixed = grantee(
        &system,
        &a,
        "mixed_ab",
        &[ResourceAction::View, ResourceAction::Audit],
    )
    .await;
    grant(&system, &b, ResourceAction::Reveal, "mixed_ab").await;

    for caller in [
        &mixed,
        &session(&system, "owner_ab"),
        &session(&system, "owner_ab2"),
    ] {
        let all = list_secret_abilities(caller)
            .await
            .expect("batch abilities");
        let ids: HashSet<&String> = all.keys().collect();
        assert!(ids.contains(&a) && ids.contains(&b) && ids.contains(&c));
        for (id, abilities) in &all {
            assert_eq!(
                *abilities,
                secret_abilities(caller, id)
                    .await
                    .expect("single abilities"),
                "abilities differ for {id}"
            );
        }
    }
    let mine = list_secret_abilities(&mixed).await.unwrap();
    assert!(mine[&a].view && mine[&a].audit && !mine[&a].reveal);
    assert!(mine[&b].reveal && !mine[&b].view);
    assert_eq!(mine[&c], neutrino::SecretAbilities::default());
}

#[tokio::test]
async fn delete_removes_chain_head_and_version_history_happy_path() {
    let system = system_valence().await;
    let sid = create_as_owner(&system, "owner_del", "doomed").await;
    let owner = session(&system, "owner_del");
    delete_vault_secret(&session_store(&owner), sid.clone())
        .await
        .expect("owner delete on session cascades to satellite rows");

    let head = NeutrinoSecretAuditHead::get(&sid, &system, valence::use_!(r"**Test:** Fixture **Neutrino Secret Audit Head** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("head read");
    assert!(head.is_none(), "chain head must go with its secret");
    let metas = NeutrinoSecretVersionMeta::query(&system, valence::use_!(r"**Test:** Fixture **Neutrino Secret Version Meta** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .where_secret_id(StringPredicate::Equals(sid.clone()))
        .await
        .expect("meta rows");
    assert!(metas.is_empty(), "version history must go with its secret");
    // Audit rows stay (their parent link is nulled) and still form one chain.
    let links = chain_links(&system, &sid).await;
    verify_audit_chain(&links).expect("chain verifies after delete");
    assert_eq!(links.last().map(|l| l.action.as_str()), Some("delete"));
}
