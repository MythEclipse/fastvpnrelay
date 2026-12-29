use laravel::prelude::*;
use serde_json::json;

use crate::http::handlers::vpn_optimize;
use crate::http::handlers::vpn_region;
use crate::http::handlers::vpn_relay;
use crate::http::handlers::vpn_rotate;

pub fn routes(route: &mut Router) {
    route.get("/version", async || Json(json!({ "laravel": laravel::VERSION })));
    route.get("/vpn", vpn_rotate::status);
    route.post("/vpn/optimize", vpn_optimize::store);
    route.post("/rotate", vpn_rotate::store);
    route.post("/region", vpn_region::store);
    route.any("/relay", vpn_relay::handle);
}
