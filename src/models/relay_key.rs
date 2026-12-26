use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::proxy::auth::{generate_token, hash_token};

/// A revocable public relay API key. Only the SHA-256 hash is stored.
#[model]
pub struct RelayKey {
    pub id: i64,
    pub name: String,
    pub token_hash: String,
    pub enabled: bool,
    pub rpm: i64,
    pub max_concurrent: i64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[factory(RelayKey)]
pub struct RelayKeyFactory;

impl RelayKeyFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<RelayKey> {
        let token = generate_token();
        create!(RelayKey {
            name: format!("key-{}", fake.unique().alphanumeric(8).to_lowercase()),
            token_hash: hash_token(&token),
            enabled: true,
            rpm: 60,
            max_concurrent: 16,
        })
    }
}
