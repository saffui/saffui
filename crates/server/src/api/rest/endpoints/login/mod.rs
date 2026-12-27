//! The hosted sign-in page: plain HTML, and one script where a security
//! key is asked, or a mailed link opened.

pub mod consent;
pub(crate) mod key_form;
pub mod link;
pub mod page;
pub mod password;
