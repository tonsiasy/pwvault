mod dispatch;
mod peer;
mod server;
mod session;
mod web;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // `--systemd` is accepted for unit-file symmetry; startup mode is auto-detected
    // (socket activation vs self-bind) regardless.
    server::run().await
}
