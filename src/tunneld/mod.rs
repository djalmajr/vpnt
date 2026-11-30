//! Linux tunneld protocol and authenticated runtime client.
pub mod admin;
pub mod attest;
mod backend;
mod cleanup;
pub mod client;
pub mod fortinet_instance;
mod fortinet_network;
pub mod handshake;
pub mod instance_protocol;
pub mod ipsec_instance;
mod network;
mod observer;
pub mod policy;
pub mod protocol;
pub mod server;

pub const SOCKET_PATH: &str = "/run/vpnt/tunneld.sock";
