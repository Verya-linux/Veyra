//! Veyra sandbox engine: host capability inspection, security state, and
//! execution environment construction.
//!
//! Implements `docs/specification/execution.md`.

pub mod capabilities;
pub mod cgroups;
pub mod engine;
pub mod host;
pub mod profile;
pub mod seccomp;

pub use capabilities::{
    inspect_host, CapabilityReport, Mechanism, MechanismState, SecurityState,
};
pub use engine::{
    build_command, parse_profile, ExecutionPlan, ExecutionRequest, ExecutionResult, SandboxEngine,
};
pub use host::HostIntegration;
pub use profile::{IsolationProfile, PortableProfile};
pub use cgroups::CgroupScope;
pub use seccomp::SeccompFilter;
