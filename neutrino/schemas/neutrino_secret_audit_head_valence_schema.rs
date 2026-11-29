use crate::privacy_policies::{NEUTRINO_SECRET_AUDIT_HEAD_ENTITY, NEUTRINO_SUPER_USER};
use valence::prelude::*;
use valence::privacy_policies::common::SYSTEM_ONLY;

valence_schema! {
    NeutrinoSecretAuditHead {
        repository: "https://github.com/unified-field-dev/neutrino",
        table: "neutrino_secret_audit_head",
        version: "0.1.0",
        database: crate::embedded_surreal::DEFAULT_STORAGE,
        description: "Latest audit event per secret, so appends chain without reading the audit rows",

        policies: {
            read: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_AUDIT_HEAD_ENTITY, SYSTEM_ONLY],
            },
            create: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_AUDIT_HEAD_ENTITY, SYSTEM_ONLY],
            },
            update: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_AUDIT_HEAD_ENTITY, SYSTEM_ONLY],
            },
            delete: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_AUDIT_HEAD_ENTITY, SYSTEM_ONLY],
            },
        },

        fields: [
            id: {
                // The bare secret id.
                r#type: FieldType::String,
                primary_key: true,
                required: true,
            },
            secret: {
                r#type: FieldType::Record("neutrino_secret"),
                required: true,
            },
            secret_id: {
                // Bare secret id, for the Gauge check.
                r#type: FieldType::String,
                required: true,
            },
            head: {
                // Display id of the newest event (`neutrino_secret_audit_event:<digest>`).
                r#type: FieldType::String,
                required: true,
            },
            updated_at: {
                r#type: FieldType::DateTime,
                required: true,
            },
        ],

        connections: [
            secret: {
                table: "neutrino_secret",
                cardinality: HasOne,
                required: true,
                on_delete: Cascade,
            },
        ],
    }
}
