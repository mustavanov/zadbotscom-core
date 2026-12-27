pub mod crypto;
pub mod executor;
pub mod services;
pub mod vault;
pub mod watcher;
pub mod wire;
pub mod workflow;

/// Explicitly install the `ring` rustls CryptoProvider once per process.
/// Required because `mongodb` pulls in `aws-lc-rs` while `tokio-tungstenite`/`sqlx` pull in `ring`.
pub fn init_tls() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
