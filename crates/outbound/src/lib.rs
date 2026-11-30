//! What leaves the deployment, behind the ports of the core. This crate dials
//! out and reads no table: what it sends was decided, and kept, before it.

pub mod mail;
mod message;
mod smtp;
#[cfg(test)]
mod testing;
