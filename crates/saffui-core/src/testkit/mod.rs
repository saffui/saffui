//! What tests use in place of the adapters: doubles that never touch a
//! network, a way to drive a future that never has to wait, and the contract
//! every storage adapter must pass. Beside them, what a test binary checks of
//! its own layout.

pub mod clock;
pub mod contract;
pub mod crypto;
pub mod delivery;
pub mod digest;
pub mod documents;
pub mod drive;
pub mod fixtures;
pub mod layout;
pub mod memory;
pub mod random;
