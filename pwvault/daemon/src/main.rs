mod dispatch;
mod peer;
mod session;

fn main() {
    eprintln!(
        "pwvaultd (socket: {})",
        pwvault_protocol::socket_path().display()
    );
}
