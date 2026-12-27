//! Runtime resolution (`runtime.md` Section 8).

use std::collections::BTreeMap;

use semver::Version;

use veyra_core::error::{Result, VeyraError};

use crate::{parse_runtime_version, ModuleRequirement, RuntimeDescriptor, VersionRange};

/// A resolved Runtime version.
#[derive(Debug, Clone)]
pub struct Resolution {
    pub runtime: String,
    pub version: Version,
    pub descriptor: RuntimeDescriptor,
    pub modules: Vec<String>,
}

/// Resolves Runtime requirements against a set of available descriptors.
#[derive(Debug, Default)]
pub struct Resolver {
    available: Vec<RuntimeDescriptor>,
}

impl Resolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an available Runtime descriptor.
    pub fn add(&mut self, descriptor: RuntimeDescriptor) {
        self.available.push(descriptor);
    }

    /// Resolve a requirement to the highest matching version.
    ///
    /// `modules` may contain `name` or `name@revision` entries.
    pub fn resolve(
        &self,
        runtime: &str,
        version_req: &str,
        modules: &[String],
    ) -> Result<Resolution> {
        let range = VersionRange::parse(version_req)?;
        let mut candidates: Vec<&RuntimeDescriptor> = self
            .available
            .iter()
            .filter(|d| d.runtime == runtime)
            .filter(|d| {
                parse_runtime_version(&d.version)
                    .map(|v| range.matches(&v))
                    .unwrap_or(false)
            })
            .collect();

        if candidates.is_empty() {
            return Err(VeyraError::RuntimeError(format!(
                "no Runtime '{runtime}' matches version requirement '{version_req}'"
            )));
        }

        // Prefer the highest version.
        candidates.sort_by(|a, b| {
            parse_runtime_version(&b.version)
                .unwrap()
                .cmp(&parse_runtime_version(&a.version).unwrap())
        });

        let mut last_error = None;
        for candidate in candidates {
            match self.check_modules(candidate, modules) {
                Ok(()) => {
                    let version = parse_runtime_version(&candidate.version)?;
                    return Ok(Resolution {
                        runtime: runtime.to_string(),
                        version,
                        descriptor: candidate.clone(),
                        modules: modules.to_vec(),
                    });
                }
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            VeyraError::RuntimeError(format!(
                "no Runtime '{runtime}' satisfies the requested modules"
            ))
        }))
    }

    fn check_modules(&self, descriptor: &RuntimeDescriptor, modules: &[String]) -> Result<()> {
        let module_abi = descriptor.parsed_module_abi()?;
        for req in modules {
            let parsed = ModuleRequirement::parse(req)?;
            if !descriptor.modules.iter().any(|m| m == &parsed.name) {
                return Err(VeyraError::RuntimeError(format!(
                    "Runtime '{}' {} does not provide module '{}'",
                    descriptor.runtime, descriptor.version, parsed.name
                )));
            }
            if let Some(revision) = parsed.revision {
                let abi = module_abi.get(&parsed.name).ok_or_else(|| {
                    VeyraError::RuntimeError(format!(
                        "module '{}' has no declared ABI; cannot satisfy revision {}",
                        parsed.name, revision
                    ))
                })?;
                if !abi.satisfies(revision) {
                    return Err(VeyraError::RuntimeError(format!(
                        "module '{}' revision {} is not compatible with requested revision {}",
                        parsed.name, abi.revision, revision
                    )));
                }
            }
        }
        Ok(())
    }

    /// Check that Runtime dependencies are acyclic.
    pub fn check_acyclic(&self) -> Result<()> {
        let mut by_id: BTreeMap<&str, &RuntimeDescriptor> = BTreeMap::new();
        for d in &self.available {
            by_id.insert(d.runtime.as_str(), d);
        }
        let mut visiting = Vec::new();
        let mut visited = std::collections::HashSet::new();
        for d in &self.available {
            visit(d, &by_id, &mut visiting, &mut visited)?;
        }
        Ok(())
    }
}

fn visit<'a>(
    descriptor: &'a RuntimeDescriptor,
    by_id: &BTreeMap<&'a str, &'a RuntimeDescriptor>,
    visiting: &mut Vec<&'a str>,
    visited: &mut std::collections::HashSet<&'a str>,
) -> Result<()> {
    if visited.contains(descriptor.runtime.as_str()) {
        return Ok(());
    }
    if visiting.contains(&descriptor.runtime.as_str()) {
        return Err(VeyraError::RuntimeError(format!(
            "cyclic Runtime dependency involving '{}'",
            descriptor.runtime
        )));
    }
    visiting.push(descriptor.runtime.as_str());
    if let Some(deps) = &descriptor.dependencies {
        for dep in deps {
            if let Some(next) = by_id.get(dep.runtime.as_str()) {
                visit(next, by_id, visiting, visited)?;
            }
        }
    }
    visiting.pop();
    visited.insert(descriptor.runtime.as_str());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Abi, HostRequirements};

    fn descriptor(runtime: &str, version: &str, modules: &[&str]) -> RuntimeDescriptor {
        RuntimeDescriptor {
            schema: crate::RUNTIME_SCHEMA.to_string(),
            runtime: runtime.to_string(),
            version: version.to_string(),
            abi: Abi {
                family: "veyra-linux".to_string(),
                revision: 1,
                libc: "glibc".to_string(),
                minimum_glibc: "2.31".to_string(),
            },
            modules: modules.iter().map(|s| s.to_string()).collect(),
            module_abi: None,
            host_requirements: Some(HostRequirements::default()),
            dependencies: None,
            extra: Default::default(),
        }
    }

    #[test]
    fn resolves_highest_matching() {
        let mut resolver = Resolver::new();
        resolver.add(descriptor("org.veyra.Platform", "1.0", &["base"]));
        resolver.add(descriptor("org.veyra.Platform", "1.2", &["base"]));
        resolver.add(descriptor("org.veyra.Platform", "2.0", &["base"]));

        let res = resolver
            .resolve("org.veyra.Platform", "^1.0", &["base".to_string()])
            .unwrap();
        assert_eq!(res.version, Version::new(1, 2, 0));
    }

    #[test]
    fn missing_runtime_errors() {
        let resolver = Resolver::new();
        let err = resolver
            .resolve("org.veyra.Platform", "1.0", &[])
            .unwrap_err();
        assert!(err.to_string().contains("no Runtime"));
    }

    #[test]
    fn missing_module_errors() {
        let mut resolver = Resolver::new();
        resolver.add(descriptor("org.veyra.Platform", "1.0", &["base"]));
        let err = resolver
            .resolve("org.veyra.Platform", "1.0", &["graphics".to_string()])
            .unwrap_err();
        assert!(err.to_string().contains("does not provide module"));
    }
}
