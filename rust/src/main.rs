#[allow(dead_code)]
mod cairn_verified;
mod cli_mcp;
mod driver_android;
mod driver_desktop;
mod driver_x86sim;
mod fleet;
mod gateway;
mod http_client;
mod pixel;
mod proc_monitor;
mod types;
mod verifier_rl;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let invoked_as = args
        .first()
        .and_then(|p| std::path::Path::new(p).file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let is_serve = !invoked_as.ends_with("mobile-sandbox-mcp")
        && args.get(1).map(|s| s.as_str()) == Some("serve");

    let rt = if is_serve {
        let workers = std::env::var("MOBILE_SANDBOX_WORKERS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| (1..=32).contains(&n))
            .unwrap_or(4);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }
    .expect("failed to build tokio runtime");

    rt.block_on(cli_mcp::run());
}
