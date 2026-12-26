use laravel::auth::policy;

use crate::models::{RelayKey, User};

pub struct RelayKeyPolicy;

/// Lets every user who may open the admin panel manage relay keys. Narrow it to your rules.
#[policy]
impl RelayKeyPolicy {
    pub fn view_any(_user: &User) -> bool {
        true
    }

    pub fn create(_user: &User) -> bool {
        true
    }

    pub fn update(_user: &User, _record: &RelayKey) -> bool {
        true
    }

    pub fn delete(_user: &User, _record: &RelayKey) -> bool {
        true
    }
}
