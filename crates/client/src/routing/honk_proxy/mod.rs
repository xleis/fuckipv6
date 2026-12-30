//! L4 proxy data plane built on `honk-netstack` (from `daeuniverse/honk`) running
//! over `fuckipv6`'s encrypted P2P/Relay virtual LAN.

pub mod client_stack;
pub mod exit_server;
pub mod protocol;
pub mod sniff;

#[cfg(target_os = "windows")]
mod windows_firewall;

pub use client_stack::HonkProxyBridge;
pub use exit_server::ExitProxyServer;
pub use protocol::EXIT_L4_PROXY_PORT;
