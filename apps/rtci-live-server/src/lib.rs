#![forbid(unsafe_code)]

//! `rtci-live-server`: single-binary low-latency live broadcast server built on `rtci 1.1.0`,
//! `rtci-sfu 1.1.0`, `rtci-whip 1.1.0`, `rtci-ingest 1.1.0`, `rtci-record 1.1.0`,
//! `rtci-stream-driver 1.1.0`, `rtci-swarm`, and `rtci-live-chat`.

pub mod dc_hub;
pub mod dvr;
pub mod ingest;
pub mod live_sfu;
pub mod media_pipeline;
pub mod routes;
pub mod state;
pub mod swarm_hub;

pub use dvr::{ClipFormat, ClipSummary, DvrConfig, DvrEngine, DvrStatus};
pub use ingest::{IngestProtocol, IngestStatsSnapshot};
pub use live_sfu::{LiveSfu, LiveSfuDriver, SfuMetricsSnapshot};
pub use routes::build_router;
pub use state::{AppState, ServerConfig};
