//! Test application factory used by `#[laravel::test]` (SQLite in memory, one fresh migrated
//! database per test).

use laravel::Application;
use laravel::foundation::ApplicationBuilder;

#[must_use]
pub fn create() -> Application {
    configure().create()
}

pub fn configure() -> ApplicationBuilder {
    crate::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("APP_URL", "https://chat.test"),
            ("AGENTCHAT_ALLOW_INSECURE_HTTP", "true"),
            ("AGENTCHAT_BLOBS", "on"),
            ("AGENTCHAT_BLOB_DIR", ""),
            ("AGENTCHAT_BLOB_DISK", ""),
            ("AGENTCHAT_HUB", "local"),
            ("AGENTCHAT_RELEASES_URL", ""),
            ("AGENTCHAT_TRUSTED_PROXIES", ""),
            ("BCRYPT_ROUNDS", "4"),
            ("BROADCAST_CONNECTION", "discard"),
            ("CACHE_STORE", "memory"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("DB_CONNECTION", "sqlite"),
            ("FEATURE_STORE", "memory"),
            ("INERTIA_SSR", "false"),
            ("LOG_CHANNEL", "stderr"),
            ("MAIL_MAILER", "log"),
            ("OTEL_SDK_DISABLED", "true"),
            ("QUEUE_CONNECTION", "sync"),
            ("SERVER_SIGNING_KEY", ""),
            ("SESSION_DRIVER", "memory"),
            ("SMS_SENDER", "log"),
            ("WORKFLOW_STORE", "memory"),
        ])
        .refresh_database()
}
