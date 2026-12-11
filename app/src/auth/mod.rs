//! Authentication client. There is no local-only login: accounts live in the
//! central service and the client only ever sees an opaque session token.

pub mod client;
pub mod secure_storage;
pub mod session;
pub mod validation;

pub use client::{AuthClient, AuthError, SessionInfo};
pub use session::StoredSession;
