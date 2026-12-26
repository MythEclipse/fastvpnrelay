#![recursion_limit = "256"]

pub mod admin;
mod app;
pub mod config;
mod console;
pub mod events;
pub mod http;
pub mod listeners;
pub mod models;
pub mod policies;
pub mod proxy;
pub mod routes;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
pub mod testing;

pub use app::{configure, create};
