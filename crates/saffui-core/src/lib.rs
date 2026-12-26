//! The heart of the product: what it knows and decides, with no web framework,
//! no SQL driver and no cryptographic library linked.

pub mod app;
pub mod audit;
pub mod authz;
pub mod chronicle;
pub mod claims;
pub mod clients;
pub mod consent;
pub mod directory;
pub mod egress;
pub mod error;
pub mod events;
pub mod features;
pub mod ids;
pub mod instant;
pub mod keys;
pub mod login;
pub mod oidc;
pub mod ports;
pub mod readiness;
pub mod retention;
pub mod secret;
pub mod settings;
pub mod tenancy;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod tokens;
