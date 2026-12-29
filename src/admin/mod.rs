pub mod actions;
pub mod dashboard;
pub mod pages;
pub mod resources;

use halogen::{AssetModule, Colors, Panel, ThemeMode};
use halogen_react::React;

use crate::http::handlers::dashboard_usage;
use crate::models::User;
use crate::policies::AdminPolicy;

pub fn panel() -> Panel<User> {
    Panel::new(AdminPolicy::view_panel)
        .renderer::<React>()
        .path("/admin")
        .brand_name("FastVPN Relay")
        .brand_logo("/images/brand-logo-light.svg")
        .dark_mode_brand_logo("/images/brand-logo-dark.svg")
        .brand_logo_collapsed("/images/brand-icon.svg")
        .brand_logo_height("2.25rem")
        .favicon("/favicon.svg")
        .colors(Colors::new().primary("#E56A4A"))
        .default_theme_mode(ThemeMode::Dark)
        .theme("/build/halogen/theme.css")
        .asset_module(AssetModule::new(React, "/build/halogen-extensions/extensions.js").pages(["RelayDashboardPage"]))
        .home_url("/admin/overview")
        .custom_page::<pages::RelayDashboardPage>()
        .resource::<resources::RelayKeyResource>()
        .resource::<resources::RelayUsageResource>()
        .authenticated_routes(|route| {
            route.get("/api/usage-stats", dashboard_usage::stats);
            route.post("/api/rotate-vpn", dashboard_usage::rotate_vpn);
            route.post("/api/optimize-vpn", dashboard_usage::optimize_vpn);
        })
}
