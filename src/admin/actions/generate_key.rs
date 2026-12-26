use halogen::action::ResourceAction;
use halogen::form::TextInput;
use halogen::{Action, ActionDefinition, ActionResult, Icon, Input, Notification};
use laravel::auth::Access;
use laravel::model::create;
use serde::{Deserialize, Serialize};

use crate::admin::resources::RelayKeyResource;
use crate::models::{RelayKey, User};
use crate::proxy::auth::{generate_token, hash_token};
use crate::proxy::db_sync;

#[derive(Input, Serialize, Deserialize)]
pub struct GenerateKeyInput {
    pub name: String,
    pub rpm: i64,
    pub max_concurrent: i64,
}

/// Creates a public relay API key and shows its raw token exactly once.
#[derive(Action)]
pub struct GenerateKey;

impl ResourceAction<RelayKeyResource> for GenerateKey {
    type Input = GenerateKeyInput;

    fn definition(definition: ActionDefinition<(), GenerateKeyInput>) -> ActionDefinition<(), GenerateKeyInput> {
        definition.label("Generate API key").icon(Icon::KeyRound).schema((
            TextInput::new(GenerateKeyInput::name).required().max_length(64),
            TextInput::new(GenerateKeyInput::rpm).required().min_value(1),
            TextInput::new(GenerateKeyInput::max_concurrent).required().min_value(1),
        ))
    }

    async fn authorize(user: &User) -> laravel::Result<Access> {
        Ok(if user.email_verified_at.is_some() {
            Access::allow()
        } else {
            Access::deny("Verify your email to manage relay keys.")
        })
    }

    async fn handle(_user: &User, input: GenerateKeyInput) -> laravel::Result<ActionResult> {
        let token = generate_token();
        create!(RelayKey {
            name: input.name.clone(),
            token_hash: hash_token(&token),
            enabled: true,
            rpm: input.rpm,
            max_concurrent: input.max_concurrent,
        })
        .await?;
        let _ = db_sync::sync_db_to_file().await;
        Ok(ActionResult::success(
            Notification::new(format!("API key '{}' created.", input.name))
                .body(format!(
                    "Copy this token now. It is not stored and will not be shown again:\n\n{}",
                    token
                ))
                .persistent(),
        ))
    }
}
