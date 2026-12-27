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

**Specification v0.1 — Proposed.** No implementation exists yet. This repository
contains the normative specification set and the architecture document.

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

## Planned Repository Layout

The implementation will follow the layout below. Only `docs/` and `LICENSE` exist
at v0.1.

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
│   ├── veyr/
│   ├── veyra-core/
│   ├── veyra-package/
│   ├── veyra-runtime/
│   ├── veyra-sandbox/
│   ├── veyra-storage/
│   ├── veyra-repository/
│   ├── veyra-security/
│   └── veyra-manifest/
├── tools/
│   ├── veyra-build/
│   └── veyra-inspect/
├── schemas/
│   ├── manifest/
│   └── repository/
├── tests/
│   ├── integration/
│   ├── compatibility/
│   └── security/
└── examples/
    └── hello-world/
```

---

## Roadmap

| Phase | Deliverable |
|---|---|
| 1 | Specification v0.1 |
| 2 | Core Package Manager (Rust CLI, VAPP reader, manifest parser, installer, remover, verifier) |
| 3 | Runtime System (installer, resolver, versioning, shared storage, dependencies) |
| 4 | Execution Engine (Portable execution, Bubblewrap, namespaces, permissions, Wayland/X11) |
| 5 | Repository Infrastructure (OCI, TUF, differential updates, atomic deployment) |
| 6 | Developer Ecosystem (SDK, build tool, GUI manager, official repository) |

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
