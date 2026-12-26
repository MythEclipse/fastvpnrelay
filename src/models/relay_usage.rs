use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

#[model]
pub struct RelayUsage {
    pub id: i64,
    pub relay_key_id: Option<i64>,
    pub key_name: String,
    pub method: String,
    pub host: String,
    pub port: i64,
    pub allowed: bool,
    pub reason: Option<String>,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[factory(RelayUsage)]
pub struct RelayUsageFactory;

impl RelayUsageFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<RelayUsage> {
        create!(RelayUsage {
            key_name: format!("key-{}", fake.unique().alphanumeric(8).to_lowercase()),
            method: "CONNECT".to_owned(),
            host: format!("{}.example.com", fake.unique().alphanumeric(8).to_lowercase()),
            port: 443,
            allowed: true,
            bytes_in: 0,
            bytes_out: 0,
        })
    }
}
