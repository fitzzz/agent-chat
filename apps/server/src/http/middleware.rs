//! Inertia middleware: props shared with every dashboard page.

use laravel::inertia::{self, Props, props};
use laravel::prelude::*;

use crate::config::ServerSettings;
use crate::http::support::server_url;
use crate::store::users::UserRow;

#[derive(Debug)]
pub struct HandleInertiaRequests;

impl inertia::Middleware for HandleInertiaRequests {
    async fn share(&self, request: &Request) -> laravel::Result<Props> {
        let user: Option<UserRow> = request.user().await?;
        let config = laravel::config();
        let insecure =
            config.section::<ServerSettings>().allow_insecure_http && !request.is_secure();
        Ok(props! {
            app_name => agentchat_brand::Brand::CURRENT.display_name,
            user => user.map(|user| serde_json::json!({ "handle": user.handle, "name": user.name })),
            insecure_http_warning => insecure,
            server_url => server_url(),
        })
    }

    fn error_page(&self) -> Option<&str> {
        Some("Error")
    }
}
