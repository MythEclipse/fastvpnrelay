use laravel::auth::policy;

use crate::models::{RelayUsage, User};

pub struct RelayUsagePolicy;

/// Usage rows are written by the proxy; the panel can only read them.
#[policy]
impl RelayUsagePolicy {
    pub fn view_any(_user: &User) -> bool {
        true
    }

    pub fn create(_user: &User) -> bool {
        false
    }

    pub fn update(_user: &User, _record: &RelayUsage) -> bool {
        false
    }

    pub fn delete(_user: &User, _record: &RelayUsage) -> bool {
        false
    }
}
