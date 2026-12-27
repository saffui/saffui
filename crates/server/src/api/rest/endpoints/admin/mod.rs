//! The administration plane, under `/admin/v1`. Every handler declares the
//! capability it requires in its macro: `tests/server/capabilities.rs` reads
//! them.

pub mod audit;
pub mod client;
pub mod features;
pub mod group;
pub mod key;
mod listing;
pub mod mapper;
pub mod policy;
pub mod realm;
pub mod relation;
pub mod role;
pub mod settings;
pub mod sign_in;
pub mod signal_stream;
pub mod user;
mod views;
pub mod webhook;
