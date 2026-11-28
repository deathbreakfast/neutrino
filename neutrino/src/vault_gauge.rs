//! Gauge per-secret authorization for Neutrino vault APIs.
//!
//! Vault reveal/edit/delete gates use [`actor_can_secret`] / [`ensure_actor_can_secret`].
//! Coarse create uses [`ensure_can_create_secret`].

use gauge::actor_can_raw::actor_can_raw;
use gauge::generated::PermissionDomain;
use gauge::resource_permissions::{
    ensure_resource_permission_bundle, permission_name, seed_resource_kind_catalog, ActorId,
    KindDefaultGroups, ResourceAction, ResourceKindDescriptor, ResourcePermissionError,
    ResourcePermissionPolicy, ResourcePermissionSpec, StaticPermissionGate, UmbrellaPolicy,
};
use lepton_identity::service_users::{is_managed_service_name, ServiceUserId};
use valence::{Actor, Model, Valence};

use crate::canonical_secret_id::canonical_secret_id;
use crate::error::{NeutrinoError, NeutrinoResult};
use crate::generated::NeutrinoSecret;
use crate::sealed_store::ValenceSealedStore;

/// The Neutrino secret resource kind, as Gauge sees it.
///
/// Neutrino owns these strings. `prefix` and the group ids are primary keys in deployed
/// `permission`, `permission_domain`, and `permission_group` rows, so changing one is a
/// data migration.
///
/// Two things set secrets apart from other kinds:
///
/// - `actions` includes [`ResourceAction::Reveal`], the permission that gates plaintext.
/// - `umbrella` is [`UmbrellaPolicy::None`], so sealing a secret grants nothing to
///   `neutrino.secret.viewers` or `.operators`. Reading a secret needs owners-group
///   membership or an explicit per-secret grant. `editors` deliberately points at the
///   operators group so there is no standing edit-only umbrella to grant against.
pub const NEUTRINO_SECRET: ResourceKindDescriptor = ResourceKindDescriptor {
    prefix: "neutrino_secret",
    display_label: "Neutrino secret",
    actions: ResourceAction::WITH_REVEAL,
    umbrella: UmbrellaPolicy::None,
    groups: KindDefaultGroups {
        creators: "neutrino.secret.creators",
        viewers: "neutrino.secret.viewers",
        editors: "neutrino.secret.operators",
        operators: "neutrino.secret.operators",
    },
    create_permission: "CreateNeutrinoSecrets",
};

/// Coarse create gate for secrets.
///
/// `rule_name` keeps the `gauge::` namespace it had when Gauge owned this const, since
/// Valence privacy rule names are matched by string. Neutrino's own schemas use
/// `privacy_policies::CREATE_NEUTRINO_SECRETS_GATE` instead, which checks the
/// same permission name through raw Gauge walks.
pub const CREATE_NEUTRINO_SECRETS: StaticPermissionGate = StaticPermissionGate {
    rule_name: "gauge::CREATE_NEUTRINO_SECRETS",
    permission_name: NEUTRINO_SECRET.create_permission,
};

/// Per-secret read / update / delete gate for Valence rows.
pub const NEUTRINO_SECRET_RESOURCE: ResourcePermissionPolicy<ResourceKindDescriptor> =
    ResourcePermissionPolicy {
        rule_name: "gauge::NEUTRINO_SECRET_RESOURCE",
        kind: NEUTRINO_SECRET,
        id_field: "id",
    };

const NEUTRINO_CATALOG_DOMAIN_ID: &str = "rp_catalog_neutrino_secret";

/// Ensure Neutrino secret default groups and `CreateNeutrinoSecrets`.
///
/// Call once during **host wiring** before serving Neutrino seal/put APIs, with the boot
/// handle the host seeds Gauge with. Idempotent. It also brings secrets stored before this
/// release up to date; see [`prepare_existing_secrets`].
///
/// # Errors
///
/// Returns [`ResourcePermissionError`] when seeding the catalog or preparing an existing
/// secret fails.
pub async fn create_initial_neutrino_groups(v: &Valence) -> Result<(), ResourcePermissionError> {
    seed_resource_kind_catalog(
        v,
        NEUTRINO_SECRET,
        NEUTRINO_CATALOG_DOMAIN_ID,
        "Neutrino secret create",
        "rp_perm_create_neutrino_secrets",
    )
    .await?;
    prepare_existing_secrets(v)
        .await
        .map_err(|e| ResourcePermissionError::GaugeService {
            kind: NEUTRINO_SECRET.prefix.to_string(),
            resource_id: String::new(),
            operation: "prepare_existing_secrets".to_string(),
            source: anyhow::anyhow!(e),
        })
}

/// Bring every stored secret up to date with the current kind and schemas.
///
/// For each secret `v` can read: re-ensure its Gauge bundle with its recorded owner as
/// maintainer, which adds actions the kind gained since it was sealed (`Audit`); write
/// missing version-history rows; and seed its audit chain head.
/// Secrets owned by a non-user label (control-plane seals) have no bundle and skip the ensure.
///
/// Runs from [`create_initial_neutrino_groups`] as the boot actor the seeding already uses.
/// It is never called mid-request. Idempotent.
///
/// # Errors
///
/// Returns [`NeutrinoError::Service`] when a read or write fails.
pub async fn prepare_existing_secrets(v: &Valence) -> NeutrinoResult<()> {
    let secrets = NeutrinoSecret::query(v, valence::use_!(r"When a vault host **starts**, we read each secret's **name and recorded owner**—not the secret itself—to bring its permissions, version history and audit chain up to date."))
        .await
        .map_err(|e| NeutrinoError::service("prepare_existing_secrets", e))?;
    for secret in secrets {
        let Some(rec) = secret.id() else {
            continue;
        };
        let sid = valence::extract_id_from_record(rec)
            .map_err(|e| NeutrinoError::service("prepare_existing_secrets", e))?;
        // The owner field is readable only to System and the owner; skip what this handle
        // cannot vouch for.
        let Some(owner) = secret.owner_subject_json().and_then(owner_label_from_json) else {
            log::info!(
                "[neutrino] prepare_existing_secrets skip secret_id={sid}: owner not readable"
            );
            continue;
        };
        ensure_secret_permission_bundle(v, sid.as_str(), secret.name(), owner.as_str()).await?;
        crate::sealed_store::backfill_version_meta(v, sid.as_str()).await?;
        crate::instrumentation::backfill_audit_head(v, sid.as_str()).await?;
    }
    Ok(())
}

/// Owner label from a stored `owner_subject_json` (`{"actor": "user:alice"}` or a bare string).
fn owner_label_from_json(value: &serde_json::Value) -> Option<String> {
    let label = match value {
        serde_json::Value::String(s) => s.as_str(),
        serde_json::Value::Object(obj) => obj.get("actor").and_then(|a| a.as_str())?,
        _ => return None,
    };
    let label = label.trim();
    (!label.is_empty()).then(|| label.to_string())
}

/// Fail fast when the Gauge Neutrino catalog was not seeded at boot.
///
/// Without [`create_initial_neutrino_groups`], non-System actors fail closed on every
/// vault operation with no diagnostic.
///
/// # Errors
///
/// Returns [`NeutrinoError::Config`] when the catalog domain row is missing.
pub async fn assert_neutrino_catalog_seeded(v: &Valence) -> NeutrinoResult<()> {
    let exists = PermissionDomain::get(NEUTRINO_CATALOG_DOMAIN_ID, v, valence::use_!(r"In **Gauge permissions**, we **load Permission Domain** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
        .await
        .map_err(|e| NeutrinoError::service("assert_neutrino_catalog_seeded", e))?
        .is_some();
    if exists {
        Ok(())
    } else {
        Err(NeutrinoError::service(
            "assert_neutrino_catalog_seeded",
            anyhow::anyhow!(
                "Neutrino Gauge catalog not seeded: call create_initial_neutrino_groups at worker boot"
            ),
        ))
    }
}

/// Bare Valence user id from an audit / owner label (`user:alice` → `alice`).
#[must_use]
pub fn user_id_from_actor_label(label: &str) -> Option<String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("user:") {
        let id = rest.trim();
        if id.is_empty() {
            return None;
        }
        return Some(id.to_string());
    }
    if trimmed.contains(':') {
        return None;
    }
    Some(trimmed.to_string())
}

/// Who a vault call acts for, as the store sees it.
///
/// There is no constructor from a string that authorizes. A user comes from a
/// Valence the host authenticated ([`RequestActor::from_valence`]); a built-in
/// infrastructure service is named explicitly ([`RequestActor::infra_service`]); free
/// text can only attribute audit rows ([`RequestActor::audit_label`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestActor(RequestActorKind);

#[derive(Clone, Debug, PartialEq, Eq)]
enum RequestActorKind {
    User(String),
    Service(String),
    Audit(String),
}

impl RequestActor {
    /// The actor a Valence already acts as.
    ///
    /// Returns `None` for System and Anonymous handles, for reserved control-plane
    /// user ids, and for a service user with an empty name.
    #[must_use]
    pub fn from_valence(v: &Valence) -> Option<Self> {
        match v.actor() {
            Actor::User { user_id } => {
                let id = user_id.trim();
                (!id.is_empty() && !is_reserved_user_id(id))
                    .then(|| Self(RequestActorKind::User(id.to_string())))
            }
            Actor::ServiceUser { service_name } => {
                let name = service_name.trim();
                (!name.is_empty()).then(|| Self(RequestActorKind::Service(name.to_string())))
            }
            Actor::System { .. } | Actor::Anonymous => None,
        }
    }

    /// A built-in infrastructure service such as `dns` or `smtp-boot`.
    ///
    /// Returns `None` for an empty name and for a registered service-user name
    /// (`svc:…`, `bot:…`); those reach the vault only through
    /// [`RequestActor::from_valence`] on their own handle.
    #[must_use]
    pub fn infra_service(name: &str) -> Option<Self> {
        let name = name.trim();
        (!name.is_empty() && !is_managed_service_name(name))
            .then(|| Self(RequestActorKind::Service(name.to_string())))
    }

    /// Attribution text for audit rows. Never raises the Gauge actor: a System handle
    /// carrying it is treated as Anonymous by Gauge checks. The text still names the
    /// audit actor, the viewer key and the owner [`maintainer_actor_for_put`] records
    /// on a put, so pass only text the host trusts.
    #[must_use]
    pub fn audit_label(label: impl Into<String>) -> Self {
        Self(RequestActorKind::Audit(label.into()))
    }

    /// The `user:<id>` / `service:<name>` text stored in audit rows and viewer keys.
    #[must_use]
    pub fn label(&self) -> String {
        match &self.0 {
            RequestActorKind::User(id) => format!("user:{id}"),
            RequestActorKind::Service(name) => format!("service:{name}"),
            RequestActorKind::Audit(label) => label.clone(),
        }
    }
}

fn is_reserved_user_id(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    lower == "system"
        || lower == "anonymous"
        || lower.starts_with("chronon.")
        || lower == "gluon-lab-ops"
        || lower == "gluon-system"
        || lower == "gluon.system"
}

/// Valence handle whose actor matches the request actor on the store (for Gauge checks).
#[must_use]
pub fn auth_valence_for_store(store: &ValenceSealedStore) -> Valence {
    auth_valence_for_request_actor(store.valence.as_ref(), store.request_actor.as_ref())
}

/// Build an authorization Valence from a base handle and the request actor.
///
/// With no request actor, `base` is used as is (a System base is the control-plane
/// from-start lane). A request actor never raises `base` past what it already is:
///
/// - A user request actor yields that user when `base` is System or already acts as
///   that user, and Anonymous otherwise.
/// - An audit label yields Anonymous when `base` is System, so Gauge fails closed.
/// - A service request actor naming a registered service user (`svc:…`, or the
///   retired `bot:…`) yields `base` only when `base` already acts as that same
///   service user, and Anonymous otherwise. Registered service users hold Gauge
///   grants, so one must reach the vault as its own authenticated Valence actor.
///   Built-in names such as `dns` map to `Actor::ServiceUser`.
///
/// Every downgrade is logged.
#[must_use]
pub fn auth_valence_for_request_actor(
    base: &Valence,
    request_actor: Option<&RequestActor>,
) -> Valence {
    let Some(actor) = request_actor else {
        return base.clone();
    };
    match &actor.0 {
        RequestActorKind::User(uid) => {
            let wanted = Actor::User {
                user_id: uid.clone(),
            };
            if base.actor().is_system() || base.actor() == &wanted {
                return base.with_actor(wanted);
            }
            log::warn!(
                target: "neutrino.vault.label_downgrade",
                "label={:?} base_actor={:?} outcome=anonymous reason=user_actor_without_matching_base",
                actor.label(),
                base.actor()
            );
            base.with_actor(Actor::Anonymous)
        }
        RequestActorKind::Service(name) => {
            if is_managed_service_name(name) {
                if acts_as_registered_service_user(base, name) {
                    return base.clone();
                }
                log::warn!(
                    target: "neutrino.vault.label_downgrade",
                    "label={:?} base_actor={:?} outcome=anonymous reason=managed_service_label_without_matching_actor",
                    actor.label(),
                    base.actor()
                );
                return base.with_actor(Actor::Anonymous);
            }
            base.with_actor(Actor::ServiceUser {
                service_name: name.clone(),
            })
        }
        RequestActorKind::Audit(_) => {
            if base.actor().is_system() {
                base.with_actor(Actor::Anonymous)
            } else {
                base.clone()
            }
        }
    }
}

/// Whether `base` already acts as the registered service user named `name`.
fn acts_as_registered_service_user(base: &Valence, name: &str) -> bool {
    ServiceUserId::from_actor(base.actor()).is_some_and(|id| {
        id.actor()
            == Actor::ServiceUser {
                service_name: name.to_string(),
            }
    })
}

/// System actors and Super User always pass; otherwise checks Gauge permission name.
///
/// # Errors
///
/// Propagates Gauge service failures. When `request_actor` on a System ORM handle cannot be
/// resolved to a User/ServiceUser, authorization denies rather than defaulting to System.
pub async fn actor_can_secret(
    auth_v: &Valence,
    secret_id: &str,
    action: ResourceAction,
) -> NeutrinoResult<bool> {
    if auth_v.actor().is_system() {
        return Ok(true);
    }
    if gauge::super_user::actor_is_super_user(auth_v)
        .await
        .unwrap_or(false)
    {
        return Ok(true);
    }
    let sid = canonical_secret_id(secret_id)?;
    let name = permission_name(NEUTRINO_SECRET, sid.as_str(), action);
    actor_can_raw(auth_v, &name)
        .await
        .map_err(|e| NeutrinoError::service("actor_can_secret", e))
}

/// Deny when the actor may not perform `action` on `secret_id`.
pub async fn ensure_actor_can_secret(
    auth_v: &Valence,
    secret_id: &str,
    action: ResourceAction,
) -> NeutrinoResult<()> {
    if actor_can_secret(auth_v, secret_id, action).await? {
        Ok(())
    } else {
        Err(NeutrinoError::access_denied("access this secret"))
    }
}

/// Create gate: System **or** `CreateNeutrinoSecrets` (control-plane break-glass uses System).
pub async fn ensure_can_create_secret(auth_v: &Valence) -> NeutrinoResult<()> {
    if auth_v.actor().is_system() {
        return Ok(());
    }
    if actor_can_raw(auth_v, CREATE_NEUTRINO_SECRETS.permission_name)
        .await
        .unwrap_or(false)
    {
        return Ok(());
    }
    Err(NeutrinoError::access_denied("create secrets"))
}

/// Maintainer id for Gauge ensure: request actor label, else Valence user id, else owner on put.
pub fn maintainer_actor_for_put(store: &ValenceSealedStore, owner_actor: &str) -> String {
    if let Some(actor) = store.request_actor.as_ref() {
        let label = actor.label();
        if !label.trim().is_empty() {
            return label;
        }
    }
    if let Some(uid) = store.valence.actor().user_id() {
        return format!("user:{uid}");
    }
    owner_actor.to_string()
}

/// True when `maintainer_actor` can own a Gauge owners-group membership (Lepton user).
///
/// Control-plane seals use System Valence with `owner_actor` / labels like `system` or
/// `service:…` — those persist ciphertext without a per-secret bundle (same skip pattern as
/// Gluon System app create). Session seals with `user:…` still auto-ensure.
#[must_use]
pub fn maintainer_is_gauge_user(maintainer_actor: &str) -> bool {
    let Some(uid) = user_id_from_actor_label(maintainer_actor) else {
        return false;
    };
    let lower = uid.to_ascii_lowercase();
    // Control-plane / Chronon / lab audit labels — not Lepton users.
    if lower.starts_with("chronon.")
        || lower == "gluon-lab-ops"
        || lower == "gluon-system"
        || lower == "gluon.system"
    {
        return false;
    }
    !(lower.is_empty() || lower == "system" || lower == "anonymous")
}

/// Idempotently materialize the per-secret Gauge bundle after seal (integrators do not call this).
///
/// No-ops (Ok) when the maintainer is not a Gauge user so System/control-plane seals stay
/// compatible with Gluon provider seed / DNS / registry paths.
pub async fn ensure_secret_permission_bundle(
    orm_v: &Valence,
    secret_id: &str,
    display_name: &str,
    maintainer_actor: &str,
) -> NeutrinoResult<()> {
    let sid = canonical_secret_id(secret_id)?;
    if !maintainer_is_gauge_user(maintainer_actor) {
        log::info!(
            "[neutrino] skip Gauge secret bundle (no user maintainer) secret_id={sid} maintainer={maintainer_actor}"
        );
        return Ok(());
    }
    let uid = user_id_from_actor_label(maintainer_actor).ok_or_else(|| {
        NeutrinoError::service(
            "ensure_secret_permission_bundle",
            anyhow::anyhow!("maintainer is not a user label"),
        )
    })?;
    let bare = uid.strip_prefix("user:").unwrap_or(uid.as_str()).trim();
    let actor = if orm_v.actor().is_system() {
        ActorId::user_for_system(orm_v, bare).map_err(|e| {
            NeutrinoError::service("ensure_secret_permission_bundle", anyhow::anyhow!("{e}"))
        })?
    } else {
        let from_v = ActorId::from_valence(orm_v).ok_or_else(|| {
            NeutrinoError::service(
                "ensure_secret_permission_bundle",
                anyhow::anyhow!("session Valence has no user ActorId"),
            )
        })?;
        if from_v.as_user_id() != Some(bare) {
            return Err(NeutrinoError::service(
                "ensure_secret_permission_bundle",
                anyhow::anyhow!("maintainer does not match session user"),
            ));
        }
        from_v
    };
    ensure_resource_permission_bundle(
        orm_v,
        ResourcePermissionSpec {
            kind: NEUTRINO_SECRET,
            resource_id: sid,
            display_name: display_name.to_string(),
            actions: NEUTRINO_SECRET.default_actions(),
            actor,
        },
    )
    .await
    .map_err(|e| NeutrinoError::service("ensure_secret_permission_bundle", e))?;
    Ok(())
}

/// Tear down the per-secret Gauge bundle (permissions, owners group, domain).
pub async fn delete_secret_permission_bundle(
    orm_v: &Valence,
    secret_id: &str,
) -> NeutrinoResult<()> {
    let sid = canonical_secret_id(secret_id)?;
    gauge::resource_permissions::delete_resource_permission_bundle(
        orm_v,
        NEUTRINO_SECRET,
        sid.as_str(),
    )
    .await
    .map_err(|e| NeutrinoError::service("delete_secret_permission_bundle", e))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::{
        auth_valence_for_request_actor, maintainer_is_gauge_user, user_id_from_actor_label,
        RequestActor, CREATE_NEUTRINO_SECRETS, NEUTRINO_SECRET, NEUTRINO_SECRET_RESOURCE,
    };
    use gauge::resource_permissions::{
        domain_id, owners_group_id, permission_name, permission_record_id, ResourceAction,
        ResourceKind, UmbrellaPolicy,
    };
    use valence::Actor;

    /// Moving the descriptor out of Gauge must not move a single deployed primary key.
    #[test]
    fn descriptor_keeps_the_wire_names_gauge_shipped() {
        let shipped = ResourceKind::NeutrinoSecret.descriptor();
        assert_eq!(NEUTRINO_SECRET, shipped);
        for action in ResourceAction::WITH_REVEAL {
            assert_eq!(
                permission_name(NEUTRINO_SECRET, "res-42", *action),
                permission_name(shipped, "res-42", *action)
            );
            assert_eq!(
                permission_record_id(NEUTRINO_SECRET, "res-42", *action),
                permission_record_id(shipped, "res-42", *action)
            );
        }
        assert_eq!(
            domain_id(NEUTRINO_SECRET, "res-42"),
            domain_id(shipped, "res-42")
        );
        assert_eq!(
            owners_group_id(NEUTRINO_SECRET, "res-42"),
            owners_group_id(shipped, "res-42")
        );
    }

    #[test]
    fn secrets_grant_no_kind_wide_umbrellas_and_gate_reveal() {
        assert_eq!(NEUTRINO_SECRET.umbrella, UmbrellaPolicy::None);
        assert!(NEUTRINO_SECRET.actions.contains(&ResourceAction::Reveal));
        // No standing edit-only umbrella to grant against.
        assert_eq!(
            NEUTRINO_SECRET.groups.editors,
            NEUTRINO_SECRET.groups.operators
        );
    }

    #[test]
    fn privacy_rule_names_are_unchanged() {
        assert_eq!(
            CREATE_NEUTRINO_SECRETS.rule_name,
            "gauge::CREATE_NEUTRINO_SECRETS"
        );
        assert_eq!(
            CREATE_NEUTRINO_SECRETS.permission_name,
            "CreateNeutrinoSecrets"
        );
        assert_eq!(
            NEUTRINO_SECRET_RESOURCE.rule_name,
            "gauge::NEUTRINO_SECRET_RESOURCE"
        );
    }

    #[test]
    fn user_id_from_actor_label_strips_user_prefix_happy() {
        assert_eq!(
            user_id_from_actor_label("user:alice").as_deref(),
            Some("alice")
        );
        assert_eq!(user_id_from_actor_label("bob").as_deref(), Some("bob"));
    }

    #[test]
    fn user_id_from_actor_label_rejects_empty_and_non_user_prefixes_sad() {
        assert!(user_id_from_actor_label("").is_none());
        assert!(user_id_from_actor_label("   ").is_none());
        assert!(user_id_from_actor_label("user:").is_none());
        assert!(user_id_from_actor_label("user:  ").is_none());
        assert!(user_id_from_actor_label("service:dns").is_none());
        assert!(user_id_from_actor_label("system:ops").is_none());
    }

    #[test]
    fn maintainer_is_gauge_user_accepts_human_labels_happy() {
        assert!(maintainer_is_gauge_user("user:alice"));
        assert!(maintainer_is_gauge_user("alice"));
    }

    #[test]
    fn maintainer_is_gauge_user_skips_system_and_service_sad() {
        assert!(!maintainer_is_gauge_user("system"));
        assert!(!maintainer_is_gauge_user("user:system"));
        assert!(!maintainer_is_gauge_user("user:System"));
        assert!(!maintainer_is_gauge_user("anonymous"));
        assert!(!maintainer_is_gauge_user("user:anonymous"));
        assert!(!maintainer_is_gauge_user("service:gluon"));
        assert!(!maintainer_is_gauge_user(""));
        assert!(!maintainer_is_gauge_user(
            "chronon.ensure_gluon_provider_account"
        ));
        assert!(!maintainer_is_gauge_user("gluon-lab-ops"));
        assert!(!maintainer_is_gauge_user("gluon-system"));
    }

    fn system_valence() -> valence::Valence {
        use std::sync::Arc;
        use valence::{DatabaseBackend, Valence, MEM_ENGINE_ID};

        let backend: Arc<dyn DatabaseBackend> = Arc::new(valence::InMemoryBackend::new());
        Valence::builder()
            .add_backend(MEM_ENGINE_ID, backend)
            .with_actor(Actor::System {
                operation: "test".into(),
            })
            .build()
            .expect("valence")
    }

    fn user_valence(id: &str) -> valence::Valence {
        system_valence().with_actor(Actor::User { user_id: id.into() })
    }

    #[test]
    fn request_actor_has_no_user_without_a_user_valence_sad() {
        assert!(RequestActor::from_valence(&system_valence()).is_none());
        let anon = system_valence().with_actor(Actor::Anonymous);
        assert!(RequestActor::from_valence(&anon).is_none());
        for reserved in ["system", "Anonymous", "chronon.job", "gluon-system"] {
            assert!(RequestActor::from_valence(&user_valence(reserved)).is_none());
        }
        assert!(RequestActor::infra_service("").is_none());
        assert!(RequestActor::infra_service("svc:7c9e6679").is_none());
        assert!(RequestActor::infra_service("bot:7c9e6679").is_none());
    }

    #[test]
    fn audit_label_never_authorizes_sad() {
        let system = system_valence();
        for label in ["user:alice", "alice", "system", "service:dns", ""] {
            let actor = RequestActor::audit_label(label);
            let auth = auth_valence_for_request_actor(&system, Some(&actor));
            assert!(auth.actor().is_anonymous(), "{label}: {:?}", auth.actor());
        }
        let auth = auth_valence_for_request_actor(&system, None);
        assert!(auth.actor().is_system());
    }

    #[test]
    fn user_actor_follows_its_valence_happy() {
        let alice = RequestActor::from_valence(&user_valence("alice")).expect("user actor");
        assert_eq!(alice.label(), "user:alice");
        let auth = auth_valence_for_request_actor(&system_valence(), Some(&alice));
        assert_eq!(auth.actor().user_id(), Some("alice"));
        let auth = auth_valence_for_request_actor(&user_valence("alice"), Some(&alice));
        assert_eq!(auth.actor().user_id(), Some("alice"));
    }

    #[test]
    fn user_actor_on_another_users_base_is_anonymous_sad() {
        let alice = RequestActor::from_valence(&user_valence("alice")).expect("user actor");
        let auth = auth_valence_for_request_actor(&user_valence("bob"), Some(&alice));
        assert!(auth.actor().is_anonymous(), "{:?}", auth.actor());
    }

    #[test]
    fn managed_service_actor_needs_its_own_valence_sad() {
        use lepton_identity::service_users::ServiceUserId;
        let (a, b) = (ServiceUserId::new_v4(), ServiceUserId::new_v4());
        let actor = RequestActor::from_valence(&system_valence().with_actor(a.actor()))
            .expect("service actor");
        assert_eq!(actor.label(), format!("service:svc:{}", a.as_str()));
        for base in [
            system_valence(),
            user_valence("alice"),
            system_valence().with_actor(b.actor()),
        ] {
            let auth = auth_valence_for_request_actor(&base, Some(&actor));
            assert!(auth.actor().is_anonymous(), "{:?}", auth.actor());
        }
    }

    #[test]
    fn managed_service_actor_keeps_matching_valence_happy() {
        let id = lepton_identity::service_users::ServiceUserId::new_v4();
        let base = system_valence().with_actor(id.actor());
        let actor = RequestActor::from_valence(&base).expect("service actor");
        let auth = auth_valence_for_request_actor(&base, Some(&actor));
        assert_eq!(auth.actor(), &id.actor());
    }

    #[test]
    fn infra_service_maps_to_service_user_happy() {
        let system = system_valence();
        for name in ["dns", "svc-backup"] {
            let actor = RequestActor::infra_service(name).expect("infra service");
            let auth = auth_valence_for_request_actor(&system, Some(&actor));
            assert_eq!(
                auth.actor(),
                &Actor::ServiceUser {
                    service_name: name.into()
                }
            );
        }
    }
}
