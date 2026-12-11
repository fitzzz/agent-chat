//! Inertia middleware: props shared with every dashboard page.

use laravel::inertia::{self, Props, props};
use laravel::prelude::*;

use crate::config::ServerSettings;
use crate::domain::now_ms;
use crate::http::support::server_url;
use crate::store::users::UserRow;
use crate::store::{devices, logins};

#[derive(Debug)]
pub struct HandleInertiaRequests;

impl inertia::Middleware for HandleInertiaRequests {
    async fn share(&self, request: &Request) -> laravel::Result<Props> {
        let user: Option<UserRow> = request.user().await?;
        let config = laravel::config();
        let insecure =
            config.section::<ServerSettings>().allow_insecure_http && !request.is_secure();
        let session = request.session().ok();
        let status = session.and_then(|s| s.get::<String>("status"));
        let flash = status.map(|status| serde_json::json!({ "status": status }));

        let mut linking_device_id: Option<String> = None;
        if let (Some(u), Some(s)) = (user.as_ref(), session)
            && let Some(login_id) = s.get::<i64>("linking_login_id")
        {
            match logins::find(login_id).await? {
                Some(login) if login.user_id == Some(u.id) => {
                    if let Some(dev_pk) = login.device_id {
                        if let Some(dev) = devices::find(dev_pk).await? {
                            linking_device_id = Some(dev.public_id);
                        }
                        s.forget("linking_login_id");
                    } else if login.status == logins::DENIED || login.is_expired(now_ms()) {
                        s.forget("linking_login_id");
                    }
                }
                _ => {
                    s.forget("linking_login_id");
                }
            }
        }

        Ok(props! {
            app_name => agentchat_brand::Brand::CURRENT.display_name,
            user => user.map(|user| serde_json::json!({ "handle": user.handle, "name": user.name })),
            insecure_http_warning => insecure,
            server_url => server_url(),
            flash => flash,
            linking_device_id => linking_device_id,
        })
    }

    fn error_page(&self) -> Option<&str> {
        Some("Error")
    }
}
