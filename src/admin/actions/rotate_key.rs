use halogen::{Action, ActionDefinition, ActionResult, Icon, Notification};
use laravel::auth::{Ability, Access};

use crate::admin::resources::RelayKeyResource;
use crate::models::{RelayKey, User};
use crate::policies::RelayKeyPolicy;
use crate::proxy::auth::{generate_token, hash_token};
use crate::proxy::db_sync;

/// Replaces a key's token, immediately revoking the previous one.
#[derive(Action)]
pub struct RotateKey;

impl Action<RelayKeyResource> for RotateKey {
    type Input = ();

    fn definition(definition: ActionDefinition<RelayKey>) -> ActionDefinition<RelayKey> {
        definition
            .label("Rotate token")
            .icon(Icon::RotateCcwKey)
            .requires_confirmation()
            .modal_description("The current token stops working immediately. Copy the new token once it appears.")
    }

    async fn authorize(user: &User, relay_key: &RelayKey) -> laravel::Result<Access> {
        Ability::check(RelayKeyPolicy::update, Some(user), relay_key).await
    }

    async fn handle(relay_key: &mut RelayKey, _user: &User, _input: ()) -> laravel::Result<ActionResult> {
        let token = generate_token();
        let hash = hash_token(&token);
        relay_key.update().token_hash(hash).await?;
        let _ = db_sync::sync_db_to_file().await;
        Ok(ActionResult::success(
            Notification::new(format!("Token rotated for '{}'.", relay_key.name))
                .body(format!(
                    "Copy the new token now. The old token is revoked:\n\n{}",
                    token
                ))
                .persistent(),
        ))
    }
}
