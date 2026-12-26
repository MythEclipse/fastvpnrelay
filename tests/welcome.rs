use laravel::testing::prelude::*;

#[laravel::test]
async fn root_redirects_to_the_admin_dashboard(app: Application) {
    app.get("/").await.assert_redirect_to("/admin");
}
