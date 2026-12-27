pub mod database;
pub mod http;
pub mod jwk;
pub mod jws;
pub mod mail;
pub mod node;
pub mod product;
pub mod receiver;

use std::process::Command;

use crypto::adapters::tls::OpensslTransport;
use serde_json::Value;

/// The root key every journey runs under: bootstrap seals with it, and the
/// node that serves afterwards must open with the same one.
const ROOT_KEY_VARIABLE: &str = "ROOT_KEY_OF_THE_JOURNEYS";
const ROOT_KEY: &str = "c2FmZnVpLWpvdXJuZXlzLXJvb3Qta2V5LTMyYnl0ZXM=";
/// The same key, in the clear, for a product in process beside the node.
pub const ROOT_KEY_BYTES: &[u8; 32] = b"saffui-journeys-root-key-32bytes";

/// What the cryptographic library reads of the environment, which every
/// command judges before it starts.
pub const LIBRARY_VARIABLES: [&str; 8] = [
    "SSLKEYLOGFILE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "OPENSSL_CONF",
    "OPENSSL_CONF_INCLUDE",
    "OPENSSL_MODULES",
    "OPENSSL_ENGINES",
    "CTLOG_FILE",
];

/// The built binary, without any `SAFFUI_*` variable of the machine that runs
/// the tests, nor any it gives the cryptographic library: a test must never
/// read the configuration of its host. Three settings are given by default:
/// the root key, by reference, and retention and the relay off, which their
/// journeys turn back on.
pub fn saffui_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_saffui"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("SAFFUI_") {
            command.env_remove(name);
        }
    }
    for name in LIBRARY_VARIABLES {
        command.env_remove(name);
    }
    command
        .env("SAFFUI_ROOT_KEY", format!("env://{ROOT_KEY_VARIABLE}"))
        .env(ROOT_KEY_VARIABLE, ROOT_KEY)
        .env("SAFFUI_RETENTION", "off")
        .env("SAFFUI_RELAY", "off");
    command
}

/// Whether the library of this machine knows a hybrid group, as the node does.
pub fn offers_hybrid() -> bool {
    let transport = OpensslTransport::trusting(&[], true).expect("a transport");
    transport.offers_hybrid()
}

pub fn read_json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| panic!("not JSON: {text:?}"))
}
