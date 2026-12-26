use halogen::custom::CustomPage;
use halogen::i18n::Label;
use halogen::{Icon, Width};
use laravel::auth::Access;
use serde_json::{Value, json};

use crate::models::User;
use crate::policies::AdminPolicy;

pub struct RelayDashboardPage;

impl halogen::PanelPage for RelayDashboardPage {
    type User = User;

    const SLUG: &'static str = "overview";
    const NAVIGATION_ICON: Option<Icon> = Some(Icon::Activity);
    const NAVIGATION_SORT: Option<i32> = Some(1);

    fn title() -> Label {
        Label::from("Usage & Overview")
    }

    fn navigation_label() -> Label {
        Label::from("Usage")
    }
}

impl CustomPage for RelayDashboardPage {
    type Props = Value;
    type Query = ();

    const COMPONENT: &'static str = "RelayDashboardPage";
    const MAX_CONTENT_WIDTH: Option<Width> = Some(Width::SevenExtraLarge);

    async fn authorize(user: &User) -> laravel::Result<Access> {
        Ok(if AdminPolicy::view_panel(user) {
            Access::allow()
        } else {
            Access::deny("Verify your email to view relay usage.")
        })
    }

    async fn props(_user: &User, _query: ()) -> laravel::Result<Value> {
        Ok(json!({ "initialPeriod": "24h" }))
    }
}
