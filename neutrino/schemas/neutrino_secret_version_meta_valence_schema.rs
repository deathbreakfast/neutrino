use crate::privacy_policies::{NEUTRINO_SECRET_VERSION_META_ENTITY, NEUTRINO_SUPER_USER};
use valence::prelude::*;
use valence::privacy_policies::common::SYSTEM_ONLY;

valence_schema! {
    NeutrinoSecretVersionMeta {
        repository: "https://github.com/unified-field-dev/neutrino",
        table: "neutrino_secret_version_meta",
        version: "0.1.0",
        database: crate::embedded_surreal::DEFAULT_STORAGE,
        description: "Who stored each secret version and when (no ciphertext), readable with View",

        policies: {
            read: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_VERSION_META_ENTITY, SYSTEM_ONLY],
            },
            create: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_VERSION_META_ENTITY, SYSTEM_ONLY],
            },
            update: { allow: [SYSTEM_ONLY] },
            delete: {
                always_allow: [NEUTRINO_SUPER_USER],
                allow: [NEUTRINO_SECRET_VERSION_META_ENTITY, SYSTEM_ONLY],
            },
        },

        fields: [
            id: {
                // `{secret_id}_v{version}`.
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
            version_num: {
                r#type: FieldType::Integer,
                required: true,
            },
            stored_by: {
                // Actor label (`user:<id>` or `service:<name>`).
                r#type: FieldType::String,
                required: true,
            },
            stored_at: {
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
