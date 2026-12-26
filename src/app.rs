use laravel::foundation::ApplicationBuilder;
use laravel::{Application, inertia, model};

use crate::admin;
use crate::http::middleware::{HandleInertiaRequests, example_middleware};
use crate::models::User;
use crate::routes;

laravel::db::migrations!(fn migrations = "database/migrations");

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_migrations(migrations())
        .with_schema(laravel::db::schema!("database/schema"))
        .with_providers(|providers| {
            providers.add(halogen::HalogenServiceProvider::<halogen_react::React>::new());
            providers.add(admin::panel());
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing
                .web(routes::web::routes)
                .api(routes::api::routes)
                .channels(routes::channels::routes)
                .health("/up");
        })
        .with_middleware(|middleware, _| {
            // The TLS listener in src/proxy/serve.rs terminates HTTPS in-process,
            // strips every client-supplied Forwarded/X-Forwarded-* header and sets
            // X-Forwarded-Proto: https itself. Trust those headers so generated
            // URLs (Halogen assets, redirects) are https:// instead of http://.
            middleware.trust_proxies(["*"]);
            middleware.web(|web| {
                web.append(inertia::middleware(HandleInertiaRequests))
                    .append(example_middleware);
            });
        })
}

pub fn create() -> Application {
    configure().create()
}
