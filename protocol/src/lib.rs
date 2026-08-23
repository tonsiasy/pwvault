//! pwvault client/daemon wire protocol (SP2).
pub mod frame;
pub mod messages;
pub mod paths;
pub use frame::{encode_frame, read_frame, write_frame, MAX_FRAME};
pub use messages::*;
pub use paths::socket_path;
