#![forbid(unsafe_code)]

//! `rtci-live-server`: single-binary low-latency live broadcast server built on `rtci 1.0.0`,
//! `rtci-sfu 1.0.0`, `rtci-whip 1.0.0`, `rtci-stream-driver 1.0.0`, `rtci-swarm`, and
//! `rtci-live-chat`.

pub mod dc_hub;
pub mod routes;
pub mod state;

pub use routes::build_router;
pub use state::{AppState, ServerConfig};
