//! Veyra sandbox engine: host capability inspection, security state, and
//! execution environment construction.
//!
//! Implements `docs/specification/execution.md`.

pub mod capabilities;
pub mod engine;
pub mod profile;

pub use capabilities::{
    inspect_host, CapabilityReport, Mechanism, MechanismState, SecurityState,
};
pub use engine::{
    build_command, parse_profile, ExecutionPlan, ExecutionRequest, ExecutionResult, SandboxEngine,
};
pub use profile::{IsolationProfile, PortableProfile};
