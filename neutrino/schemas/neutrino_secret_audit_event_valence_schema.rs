use crate::privacy_policies::{NEUTRINO_SECRET_AUDIT_EVENT_ENTITY, NEUTRINO_SUPER_USER};
use valence::prelude::*;
use valence::privacy_policies::common::SYSTEM_ONLY;

valence_schema! {
    NeutrinoSecretAuditEvent {
        repository: "https://github.com/unified-field-dev/neutrino",
        table: "neutrino_secret_audit_event",
        version: "0.3.0",
        database: crate::embedded_surreal::DEFAULT_STORAGE,
        description: "Append-only audit events for Neutrino (tamper-evident chain via prev_event_hash)",

        policies: {
            // Activity is for the secret's owners (Maintain) and people granted See activity
            // (Audit). Anyone holding an action on the secret may append, so refused reads
            // record their denial under the caller's own session.
            read: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_AUDIT_EVENT_ENTITY, SYSTEM_ONLY],
            },
            create: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_AUDIT_EVENT_ENTITY, SYSTEM_ONLY],
            },
            update: { allow: [SYSTEM_ONLY] },
            delete: { allow: [SYSTEM_ONLY] },
        },

        fields: [
            id: {
                r#type: FieldType::String,
                primary_key: true,
                required: true,
            },
            prev_event_hash: {
                r#type: FieldType::String,
                required: true,
            },
            actor: {
                r#type: FieldType::String,
                required: true,
            },
            action: {
                r#type: FieldType::String,
                required: true,
            },
            secret_id: {
                r#type: FieldType::String,
                required: true,
            },
            secret: {
                // Optional so secret delete can SetNull and keep the append-only audit row.
                r#type: FieldType::Record("neutrino_secret"),
                required: false,
            },
            version_num: {
                r#type: FieldType::Integer,
                required: true,
            },
            outcome: {
                r#type: FieldType::Enum(&["ok", "denied", "error"]),
                required: true,
            },
            error_message: {
                r#type: FieldType::String,
            },
            ts: {
                r#type: FieldType::DateTime,
                required: true,
            },
            detail: {
                // Extra facts for one action, outside the hash (a rename's `from` and `to`).
                r#type: FieldType::Json,
            },
        ],

        connections: [
            secret: {
                table: "neutrino_secret",
                cardinality: HasOne,
                required: false,
                on_delete: SetNull,
            },
        ],
    }
}
