//! What leaves the deployment, behind the ports of the core. This crate dials
//! out and reads no table: what it sends was decided, and kept, before it,
//! and what it reads of a client is judged after it.

pub mod auth;
pub mod document;
pub mod egress;
mod link;
pub mod logout;
mod lookup;
pub mod mail;
mod message;
mod resolve;
mod smtp;
#[cfg(test)]
mod testing;
pub mod webhook;
