# Veyra

**Universal Linux Application Runtime**
*Build Once. Run Anywhere.*

Veyra is a universal, portable, and secure application distribution system for
Linux. It standardizes how Linux applications are packaged, distributed, verified,
installed, and executed, independent of the host distribution's package manager and
library versions.

> **Freedom without Friction.**
> Universal. Portable. Independent.

---

## Status

**Phase 2 — Core Package Manager (in progress).** The specification set (v0.1)
and the first Rust implementation are in this repository:

- `crates/veyra-core` — shared types, hashing, identifier validation, strict JSON
- `crates/veyra-manifest` — application manifest and permission schema/validation
- `crates/veyra-package` — VAPP read/verify/write/sign/convert
- `crates/veyra-runtime` — Runtime descriptor, version ranges, resolution
- `crates/veyra-storage` — content store, deployments, atomic switch, rollback, GC
- `crates/veyr` — the `veyr` CLI
- `tools/veyra-build` — package builder
- `examples/hello-world` — minimal example application

Sandbox execution (Bubblewrap, namespaces, Seccomp, Landlock) and repository
distribution (OCI, TUF) are planned for later phases. On hosts without sandbox
support, `veyr run` reports that the application is running unconfined.

### Building

```
cargo build --release
cargo test
```

### Quick start

```
cargo run -p veyra-build -- examples/hello-world --output hello-world.vapp
cargo run -p veyr -- convert hello-world.vapp --to installable --output hello-world.vapply
cargo run -p veyr -- install hello-world.vapply --allow-unsigned
cargo run -p veyr -- list
cargo run -p veyr -- verify org.example.HelloWorld
cargo run -p veyr -- run org.example.HelloWorld
cargo run -p veyr -- remove org.example.HelloWorld
```

---

## Related Repositories

| Repository | Role |
|---|---|
| **Veyra** (this repository) | Specification, CLI, Runtime, execution engine |
| [Veyra-Repository](https://github.com/Verya-linux/Veyra-Repository) | Official repository server, website, publishing tools (planned) |

The official repository system is developed separately and conforms to the
specifications in this repository.

---

## Design Baseline

| Item | Specification |
|---|---|
| Project | Veyra |
| Type | Universal Application Runtime |
| License | Apache-2.0 |
| Language | Rust |
| Package | VAPP |
| Extensions | `.vapp` (Portable), `.vapply` (Installable) |
| Manifest | JSON |
| Repository | OCI-compatible |
| Storage | Content-addressed |
| Compression | Zstandard |
| Hash | SHA-256 |
| Signature | Ed25519 |
| Update security | TUF |
| Sandbox | Bubblewrap + kernel security APIs |
| Runtime | Shared + Bundled |
| Execution | Sandbox + Portable |
| Architectures | `x86_64`, `aarch64` initially |
| Display | Wayland / X11 |
| Install scope | User / System |

---

## Design Principles

1. **No Mandatory Daemon** — installing, running, and removing applications never requires a resident daemon.
2. **No Centralized Store Dependency** — no single company, store, or server is a condition of use.
3. **User-Controlled Updates** — automation is available but never forced; the default is notification.
4. **Shared Runtime First** — Runtimes are shared across applications.
5. **Portable by Design** — single-file distribution and offline execution are first-class.
6. **Sandbox by Default** — isolation is the default; other modes are explicit choices.
7. **Transparent Permissions** — permissions are human-readable and user-managed.
8. **Native Desktop Integration** — Wayland, XDG, D-Bus, PipeWire, and other standards are preferred.
9. **No Unnecessary Duplication** — content-addressed storage avoids storing the same bytes twice.
10. **Open Distribution** — anyone may operate a repository.

---

## Package Formats

| Extension | Form | Purpose |
|---|---|---|
| `.vapp` | Portable Package | Download and run directly; carry on removable media; no installation required |
| `.vapply` | Installable Package | Install under Veyra management; updates, rollback, dependency management, desktop integration |

Both forms share one internal format. A `.vapp` can be converted to a `.vapply`
without rebuilding the application content.

---

## Documentation

### Architecture

- [Architecture Overview](docs/architecture/architecture.md)

### Specification

- [Package Format (VAPP)](docs/specification/package-format.md)
- [Manifest](docs/specification/manifest.md)
- [Runtime](docs/specification/runtime.md)
- [Execution](docs/specification/execution.md)
- [Permissions](docs/specification/permissions.md)
- [Repository](docs/specification/repository.md)

### Security

- [Threat Model](docs/security/threat-model.md)

---

## Repository Layout

```
veyra/
├── Cargo.toml
├── Cargo.lock
├── LICENSE
├── README.md
├── docs/
│   ├── architecture/
│   ├── specification/
│   └── security/
├── crates/
│   ├── veyr/              # CLI
│   ├── veyra-core/        # shared types, hashing, strict JSON
│   ├── veyra-manifest/    # manifest + permissions schema
│   ├── veyra-package/     # VAPP read/verify/write/sign/convert
│   ├── veyra-runtime/     # runtime descriptor, version ranges, resolution
│   └── veyra-storage/     # content store, deployments, rollback, GC
├── tools/
│   └── veyra-build/       # package builder
├── tests/
│   └── integration/       # end-to-end tests
└── examples/
    └── hello-world/
```

Planned crates: `veyra-sandbox`, `veyra-repository`, `veyra-security`,
`veyra-inspect`.

---

## Roadmap

| Phase | Deliverable | Status |
|---|---|---|
| 1 | Specification v0.1 | Done |
| 2 | Core Package Manager (Rust CLI, VAPP reader, manifest parser, installer, remover, verifier) | In progress |
| 3 | Runtime System (installer, resolver, versioning, shared storage, dependencies) | Planned |
| 4 | Execution Engine (Portable execution, Bubblewrap, namespaces, permissions, Wayland/X11) | Planned |
| 5 | Repository Infrastructure (OCI, TUF, differential updates, atomic deployment) | Planned |
| 6 | Developer Ecosystem (SDK, build tool, GUI manager, official repository) | Planned |

**MVP completion criteria:**

```
veyr install ./hello-world.vapply
veyr runtime list
veyr run org.example.HelloWorld
veyr verify org.example.HelloWorld
veyr remove org.example.HelloWorld
```

---

## License

Apache License 2.0. See [LICENSE](LICENSE).
