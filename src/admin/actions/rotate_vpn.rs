use halogen::action::PageAction;
use halogen::{Action, ActionDefinition, ActionResult, Icon};
use laravel::auth::Access;

use crate::admin::dashboard::AdminDashboard;
use crate::models::User;
use crate::proxy::db_sync;

/// Triggers a VPN exit rotation through the native Rust VPN engine.
#[derive(Action)]
pub struct RotateVpn;

impl PageAction<AdminDashboard> for RotateVpn {
    type Input = ();

    fn definition(definition: ActionDefinition<(), ()>) -> ActionDefinition<(), ()> {
        definition
            .label("Rotate VPN exit")
            .icon(Icon::RefreshCw)
            .requires_confirmation()
            .modal_description("Switches the native Rust VPN engine to the next profile.")
    }

    async fn authorize(user: &User) -> laravel::Result<Access> {
        Ok(if user.email_verified_at.is_some() {
            Access::allow()
        } else {
            Access::deny("Verify your email to rotate the VPN exit.")
        })
    }

    async fn handle(_user: &User, _input: ()) -> laravel::Result<ActionResult> {
        let Some(vpn) = db_sync::vpn() else {
            return Ok(ActionResult::danger("Native VPN engine is not running."));
        };
        match vpn.rotate("halogen-panel", true).await {
            Ok(true) => Ok(ActionResult::success("VPN exit rotated.")),
            Ok(false) => Ok(ActionResult::danger("Rotation was skipped (already in progress).")),
            Err(err) => Ok(ActionResult::danger(format!("Rotation failed: {err}"))),
        }
    }
}
