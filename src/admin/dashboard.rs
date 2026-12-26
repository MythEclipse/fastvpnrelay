use halogen::action::PageActions;
use halogen::widgets::Widgets;
use halogen::{Dashboard, PanelPage};

use crate::admin::actions::RotateVpn;
use crate::models::User;

/// The panel's home page, at the panel's own path.
pub struct AdminDashboard;

impl PanelPage for AdminDashboard {
    type User = User;
    const SLUG: &'static str = "";
}

impl Dashboard for AdminDashboard {
    type Filters = ();

    fn widgets(widgets: Widgets<User>) -> Widgets<User> {
        widgets
    }

    fn header_actions(actions: PageActions<Self>) -> PageActions<Self> {
        actions.add::<RotateVpn>()
    }
}
