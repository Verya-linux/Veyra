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

**Phase 6 — Developer Ecosystem (in progress).** The specification set (v0.1)
and the Rust implementation through Phase 6 are in this repository:

- `crates/veyra-core` — shared types, hashing, identifier validation, strict JSON
- `crates/veyra-manifest` — application manifest and permission schema/validation
- `crates/veyra-package` — VAPP read/verify/write/sign/convert
- `crates/veyra-runtime` — Runtime descriptor, version ranges, resolution, Runtime store, GPU compatibility
- `crates/veyra-storage` — content store, deployments, atomic switch, rollback, GC
- `crates/veyra-sandbox` — host capability inspection, security state, execution engine
- `crates/veyra-sandbox-helper` — Landlock ruleset helper executed inside the sandbox
- `crates/veyra-repository` — OCI Image Layout, TUF metadata, repository client
- `crates/veyra-security` — permission profiles, human-readable presentation, trust evaluation
- `crates/veyra-runner` — shared execution logic used by the CLI and GUI
- `crates/veyra-gui` — the `veyra-manager` GUI manager (egui/eframe)
- `crates/veyra-sdk` — developer SDK: `veyra.toml` project model, manifest generation, package build, signing, key generation
- `crates/veyr` — the `veyr` CLI
- `tools/veyra-build` — package builder
- `tools/veyra-runtime-build` — Runtime bundle builder
- `tools/veyra-repo-build` — repository builder
- `tools/veyra-inspect` — package and repository inspector
- `examples/hello-world` — minimal example application

Sandbox execution uses Bubblewrap with namespaces, Seccomp, Landlock, cgroups v2,
and xdg-desktop-portal when available. Seccomp filters are passed to Bubblewrap via
`--seccomp`; Landlock rules are applied by `veyra-sandbox-helper` inside the
sandbox; cgroups v2 limits use `systemd-run --user --scope` or a delegated cgroup
directory. Host integration binds Wayland/X11 sockets, PipeWire audio, D-Bus,
the desktop portal, and camera/USB devices according to the declared permissions,
and sets the corresponding environment variables. The host is inspected at
execution time and the effective security state (S0–S4) is reported; unavailable
mechanisms are never silently ignored. Repository distribution uses OCI Image
Layout with TUF metadata (root, targets, snapshot, timestamp) and Ed25519
signatures. Repositories also publish a per-package file manifest
(`files/<id>/<version>.json`) with content-addressed file blobs so that
installs and updates fetch only the content objects missing from the local
content store; repositories without a file manifest fall back to the full
package.

### Building

```
cargo build --release
cargo test
```

### Quick start

Build the bundled example with `veyra-build`:

```
cargo run -p veyra-build -- examples/hello-world --kind installable --output hello-world.vapply
```

Or build your own project with [Veyra-Builder](https://github.com/Verya-linux/Veyra-Builder):

```
veyra-builder init ./my-app --id org.example.MyApp --name "My App" --entrypoint bin/my-app
veyra-builder build ./my-app --kind installable --output my-app.vapply
```

Then install, verify, run, and remove it:

```
veyr install hello-world.vapply --allow-unsigned
veyr list
veyr verify org.example.HelloWorld
veyr run org.example.HelloWorld
veyr remove org.example.HelloWorld
```

Runtime bundle:

```
veyra-runtime-build ./runtime-dir --output platform-1.0.vrt
veyr runtime install platform-1.0.vrt
veyr runtime list
veyr runtime info org.veyra.Platform
veyr runtime verify org.veyra.Platform 1.0
veyr runtime remove org.veyra.Platform 1.0
```

Repository:

```
veyra-repo-build --output ./repo --name local --repo-type local my-app.vapply
veyr repo add ./repo --yes
veyr repo list
veyr repo refresh
veyr search my-app
veyr install org.example.MyApp
veyr update org.example.MyApp
veyr upgrade
veyr repo remove local
```

Official repository:

```
veyr repo add https://veyra-repo.studio-nosa.live --yes
veyr search editor
veyr install org.example.Editor
```

GUI manager:

```
cargo run -p veyra-gui
```

`veyra-manager` provides tabs for installed applications (run, verify, rollback,
remove, permission editing), Runtimes, repositories (add/remove/refresh, search,
install), and host security state.

Inspect a package or repository:

```
veyra-inspect package my-app.vapply
veyra-inspect repo ./repo
```

---

## Related Repositories

| Repository | Role |
|---|---|
| **Veyra** (this repository) | Specification, CLI, Runtime, execution engine |
| [Veyra-Builder](https://github.com/Verya-linux/Veyra-Builder) | Build tool for Veyra packages (`veyra.toml` projects) |
| [Veyra-Repository](https://github.com/Verya-linux/Veyra-Repository) | Official repository server, website, submission system |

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
│   ├── veyra-runtime/     # runtime descriptor, version ranges, resolution, store, GPU
│   ├── veyra-storage/     # content store, deployments, rollback, GC
│   ├── veyra-sandbox/     # host capabilities, security state, execution engine
│   ├── veyra-sandbox-helper/ # Landlock ruleset helper
│   ├── veyra-repository/  # OCI layout, TUF metadata, repository client
│   ├── veyra-security/    # permission profiles, presentation, trust evaluation
│   ├── veyra-runner/      # shared execution logic (CLI + GUI)
│   ├── veyra-gui/         # veyra-manager GUI manager
│   └── veyra-sdk/         # developer SDK (project model, build, signing)
├── tools/
│   ├── veyra-build/       # package builder
│   ├── veyra-runtime-build/ # runtime bundle builder
│   ├── veyra-repo-build/  # repository builder
│   └── veyra-inspect/     # package and repository inspector
├── tests/
│   └── integration/       # end-to-end tests
└── examples/
    └── hello-world/       # minimal example application
```

---

## Roadmap

| Phase | Deliverable | Status |
|---|---|---|
| 1 | Specification v0.1 | Done |
| 2 | Core Package Manager (Rust CLI, VAPP reader, manifest parser, installer, remover, verifier) | Done |
| 3 | Runtime System (installer, resolver, versioning, shared storage, dependencies) | Done |
| 4 | Execution Engine (Portable execution, Bubblewrap, namespaces, permissions, Wayland/X11) | Done |
| 5 | Repository Infrastructure (OCI, TUF, differential updates, atomic deployment) | Done |
| 6 | Developer Ecosystem (SDK, build tool, GUI manager, official repository) | In progress |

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
