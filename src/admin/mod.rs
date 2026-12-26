pub mod actions;
pub mod dashboard;
pub mod resources;

use halogen::{Colors, Panel, ThemeMode};
use halogen_react::React;

use crate::models::User;
use crate::policies::AdminPolicy;

pub fn panel() -> Panel<User> {
    Panel::new(AdminPolicy::view_panel)
        .resource::<resources::RelayKeyResource>()
        .resource::<resources::RelayUsageResource>()
        .renderer::<React>()
        .path("/admin")
        .brand_name("FastVPN Relay")
        .colors(Colors::new().primary("#2563EB"))
        .default_theme_mode(ThemeMode::Dark)
        .dashboard::<dashboard::AdminDashboard>()
}
