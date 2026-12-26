use laravel::prelude::*;

pub fn routes(route: &mut Router) {
    route.redirect("/", "/admin");

    route.fallback(async || laravel::abort(404));
}
