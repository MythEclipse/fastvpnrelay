use std::process::ExitCode;

// mimalloc handles a server's many small, short-lived allocations across threads faster than the system allocator...
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn default_env(key: &str, value: &str) {
    if std::env::var_os(key).is_none() {
        unsafe { std::env::set_var(key, value) };
    }
}

fn main() -> ExitCode {
    default_env("APP_NAME", "FastVPN Relay");
    default_env("SERVER_HOST", "0.0.0.0");
    default_env("SERVER_PORT", "18443");

    let args: Vec<String> = std::env::args().collect();
    let is_proxy_server = args.len() == 1 || args[1] == "serve";

    if is_proxy_server {
        let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("failed to start tokio runtime: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = runtime.block_on(app::proxy::serve::run()) {
            eprintln!("fastvpnrelay: {err:#}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    app::configure().run()
}
