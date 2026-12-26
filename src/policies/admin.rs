use laravel::auth::policy;

use crate::models::User;

pub struct AdminPolicy;

/// Only verified users may manage the public relay.
#[policy]
impl AdminPolicy {
    pub fn view_panel(user: &User) -> bool {
        user.email_verified_at.is_some()
    }
}
