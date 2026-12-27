# Veyra Architecture

**Status:** Proposed — v0.1
**Date:** 2026-12-27
**License:** Apache-2.0

> Freedom without Friction.
> Universal. Portable. Independent.

This document describes the overall architecture of Veyra. It is the entry point to
the specification set; the normative details live in the individual specifications
listed in [Section 12](#12-specification-map).

The official repository server and website are developed in a separate repository,
[Veyra-Repository](https://github.com/Verya-linux/Veyra-Repository), which conforms
to the specifications here.

---

## 1. Purpose and Scope

Veyra is a universal application distribution and runtime system for Linux. It
standardizes how Linux applications are packaged, distributed, verified, installed,
and executed, independent of the host distribution's package manager and library
versions.

Veyra addresses five recurring problems in Linux application distribution:

| Problem | Veyra response |
|---|---|
| Every distribution has its own package format | One package format (VAPP) and one manifest model |
| System library versions differ between hosts | A shared, versioned Runtime with its own ABI |
| Application dependencies depend on the host | Runtime-owned userland; host provides only kernel and device interfaces |
| Update and security models differ per format | Content-addressed storage, atomic deployment, TUF-backed repositories |
| Developers must ship for many formats | One build, one package, every supported distribution |

**Universal** is a design goal, not a guarantee: Veyra targets a broad set of Linux
environments through a common specification and compatibility layers, and reports
per-feature compatibility explicitly (see [Section 10](#10-compatibility-model)).

### 1.1 Non-goals

- Replacing the host distribution's package manager for system software.
- Providing a mandatory app store, account system, or vendor service.
- Running on non-Linux kernels.
- Being a fork of, or binary-compatible with, Flatpak, Snap, or AppImage.

---

## 2. Design Principles

These principles are normative for all Veyra specifications. A design that violates
one of them requires an explicit, recorded exception.

| # | Principle | Meaning |
|---|---|---|
| 01 | **No Mandatory Daemon** | Installing, running, and removing applications must not require a resident daemon. |
| 02 | **No Centralized Store Dependency** | No single company, store, or server is a condition of use. |
| 03 | **User-Controlled Updates** | Automation is available but never forced; the default is notification. |
| 04 | **Shared Runtime First** | Runtimes are shared across applications to reduce duplication. |
| 05 | **Portable by Design** | Single-file distribution and offline execution are first-class. |
| 06 | **Sandbox by Default** | Isolation is the default execution mode; other modes are explicit choices. |
| 07 | **Transparent Permissions** | Permissions are human-readable, inspectable, and user-managed. |
| 08 | **Native Desktop Integration** | Wayland, XDG, D-Bus, PipeWire, and other existing standards are preferred. |
| 09 | **No Unnecessary Duplication** | Content-addressed storage avoids storing the same bytes twice. |
| 10 | **Open Distribution** | Developers, organizations, and communities may operate their own repositories. |

### 2.1 The central trade-off

Veyra does not trade security for convenience, nor convenience for security.
Sandboxing is the default, while host features that applications legitimately need
are reachable through explicit, inspectable permissions and standard desktop
interfaces. Users control updates. Developers distribute freely. No single vendor
or distribution is a dependency.

---

## 3. System Overview

Veyra is organized into six layers. Each layer has a single responsibility and a
defined interface to its neighbors.

```
┌──────────────────────────────────────────────────────────────┐
│ Application Layer                                            │
│   Veyra applications · Developer SDK · Build tools           │
├──────────────────────────────────────────────────────────────┤
│ Package & Manifest Layer                                     │
│   VAPP · Manifest · Dependency resolver · Signatures         │
├──────────────────────────────────────────────────────────────┤
│ Runtime Layer                                                │
│   Shared Runtime · Runtime Manager · Compatibility layer     │
├───────────────────────────────┬──────────────────────────────┤
│ Sandbox Engine                │ Portable Engine              │
│   Isolated execution          │ Standalone execution         │
├───────────────────────────────┴──────────────────────────────┤
│ Host Integration Layer                                       │
│   Wayland / X11 · D-Bus · Audio · GPU · Filesystem · Portal  │
├──────────────────────────────────────────────────────────────┤
│ Linux Kernel & Host OS                                       │
│   Namespaces · Seccomp · Landlock · cgroups v2 · Kernel ABI  │
└──────────────────────────────────────────────────────────────┘
```

### 3.1 Layer responsibilities

| Layer | Responsibility | Specification |
|---|---|---|
| Application | Applications, SDK, build and inspection tools | — |
| Package & Manifest | Package format, manifest schema, dependency resolution, signatures | `package-format.md`, `manifest.md` |
| Runtime | Runtime ABI, versioning, composition, resolution | `runtime.md` |
| Execution | Sandbox and Portable engines, permission enforcement | `execution.md`, `permissions.md` |
| Host Integration | Standard interfaces to display, audio, IPC, devices, files | `execution.md` |
| Kernel & Host OS | Kernel primitives and host-provided device interfaces | — |

### 3.2 Management services

The management functions are separate from the execution functions so that
front-ends other than the CLI can be built later without changing the core.

| Service | Responsibility |
|---|---|
| **Veyra Repository** | Serves packages and metadata over OCI Distribution and TUF |
| **Veyra Package Manager** | Resolves, installs, updates, removes, verifies applications |
| **Veyra Runtime Manager** | Resolves, installs, updates, removes Runtimes |
| **Veyra Security Manager** | Verifies signatures, evaluates trust, enforces permissions |
| **Veyra Update Manager** | Applies the user's update policy (manual, notify, scheduled, automatic) |

### 3.3 Process model

Veyra has no resident daemon. A `veyr` invocation is a short-lived process that
performs its work and exits.

```
                 User
                  │
                  ▼
              veyr CLI
                  │
         ┌────────┴────────┐
         ▼                 ▼
  Package Manager    Runtime Manager
         │                 │
         └────────┬────────┘
                  ▼
             Veyra Core
                  │
         ┌────────┴────────┐
         ▼                 ▼
   Local Storage     Repository
         │
         ▼
  Execution Engine
         │
         ▼
       Linux
```

- **User scope** operations (the default) run entirely as the invoking user and
  require no elevated privileges.
- **System scope** operations delegate only the privileged steps to a narrowly
  scoped helper (`veyra-helper`), which exposes a minimal, fixed API. The CLI itself
  never runs as root.
- A user-scoped background service is **optional**. It may be used for scheduled
  updates or repository refresh, but no core operation depends on it.

---

## 4. Package Model

### 4.1 Two distribution forms, one internal format

Veyra defines one internal package format and two distribution forms that share it.

| Extension | Form | Purpose |
|---|---|---|
| `.vapp` | Portable Package | Download and run directly; carry on removable media; no installation required |
| `.vapply` | Installable Package | Install under Veyra management; updates, rollback, dependency management, desktop integration |

Both forms contain the same internal structure: manifest, signatures, metadata,
layers, and checksums. The difference is the declared **package kind** and the
management operations that apply to it. A `.vapp` can be converted to a `.vapply`
(and the reverse) without rebuilding the application content.

```
example-editor.vapp / example-editor.vapply
├── vapp.json
├── signatures/
│   └── package.sig
├── metadata/
│   ├── appstream.xml
│   └── permissions.json
├── manifests/
│   ├── application.json
│   └── runtime.json
├── layers/
│   ├── application.tar.zst
│   └── resources.tar.zst
└── checksums/
    └── sha256.json
```

The archive is TAR + Zstandard. A package may reference a Shared Runtime or bundle
its own Runtime; the two are independent of the execution mode.

### 4.2 Package types

| Type | Runtime | Typical use |
|---|---|---|
| **Standard** | References a Shared Runtime | Normal applications |
| **Portable** | Bundles its Runtime | Removable media, offline use |
| **Hybrid** | Bundles some components, references others | Special dependency needs |

Portability (no external Runtime dependency) is orthogonal to sandboxing: a Portable
package can run in Sandbox mode.

### 4.3 Identity

- Application ID: reverse-DNS (`org.example.Editor`), immutable after publication.
- Version: Semantic Versioning.
- Architecture: `x86_64` and `aarch64` initially; `riscv64` and `armv7` planned.
- Multi-architecture distribution uses the OCI Image Index.

Normative details: [`package-format.md`](../specification/package-format.md),
[`manifest.md`](../specification/manifest.md).

---

## 5. Runtime Architecture

### 5.1 Shared Runtime model

Runtimes are installed and managed independently of applications. Multiple versions
of the same Runtime may be installed side by side, so updating a Runtime never
silently breaks an application that pinned an older version.

```
Veyra Runtime
├── org.veyra.Platform
│   ├── 1.0
│   └── 2.0
├── org.veyra.Platform.GTK
│   ├── 1.0
│   └── 2.0
├── org.veyra.Platform.Qt
│   └── 1.0
├── org.veyra.Platform.Electron
│   └── 1.0
└── org.veyra.Platform.Media
    └── 1.0
```

### 5.2 Modular Runtimes

A Runtime is not required to be a single monolithic image. It is composed of
modules, and only the modules an application needs are fetched.

```
org.veyra.Platform
├── Base        libc, core libraries, basic utilities
├── Graphics    OpenGL, Vulkan loader
├── Desktop     GTK, Qt, desktop integration
└── Media       GStreamer, codecs
```

A **Runtime profile** pins a compatible combination of modules so that mixing
modules cannot break the ABI.

### 5.3 Runtime ABI

Each Runtime declares an ABI identity:

```json
{
  "runtime": "org.veyra.Platform",
  "version": "1.0",
  "abi": {
    "family": "veyra-linux",
    "revision": 1,
    "libc": "glibc",
    "minimum_glibc": "2.31"
  }
}
```

The initial Runtime is a Linux userland with glibc bundled. The host provides only
interfaces that cannot be bundled:

- Linux kernel ABI
- GPU drivers
- Wayland / X11
- D-Bus
- Audio subsystem
- Input devices

GPU driver compatibility between the host driver and Runtime graphics libraries is
an explicit compatibility requirement, not an assumption.

### 5.4 Compatibility policy

| Change | Compatibility |
|---|---|
| Patch | Backward compatible |
| Minor | Backward compatible |
| Major | ABI change permitted |
| Security update | ABI preserved wherever possible |

Runtimes may depend on other Runtimes; dependency cycles are forbidden. Identical
Runtime content is stored once and shared across applications.

Normative details: [`runtime.md`](../specification/runtime.md).

---

## 6. Execution Architecture

### 6.1 Hybrid execution model

Execution mode and distribution form are independent.

| | Sandbox | Portable |
|---|---|---|
| Shared Runtime | Supported | Supported |
| Bundled Runtime | Supported | Supported |
| Filesystem isolation | Yes | Optional |
| Network restriction | Yes | Optional |
| Offline execution | Possible | Possible |
| Default | **Yes** | No |

Portable mode is not "unrestricted host execution". It is an execution mode in which
the application runs without the default isolation profile; isolation can still be
enabled. When Portable mode runs without isolation, the user is shown an explicit
warning.

### 6.2 Sandbox engine

| Technology | Role |
|---|---|
| Bubblewrap | Filesystem and namespace construction |
| Seccomp | System call filtering |
| Landlock | File access restriction |
| Linux namespaces | Process, network, mount isolation |
| cgroups v2 | Resource control |
| xdg-desktop-portal | Safe access to host capabilities |

Availability of these mechanisms depends on the host kernel and configuration.
Veyra inspects the host and **never silently ignores** an unavailable mechanism: the
effective security state is reported at execution time as a per-mechanism set
(`namespaces`, `seccomp`, `landlock`, `cgroups`, `portal`), with compact labels
`S0`–`S4` derived for display only.

### 6.3 Permission model

Permissions are grouped into categories: Network, Filesystem, Display, Audio,
Device, IPC, and Process. Each permission has one of three states: `allow`, `deny`,
or `ask`. The default is deny; only declared and granted permissions are available.

Permissions are presented in human-readable terms (for example, "Read and write
your Documents folder" rather than `filesystem=home`), and file access can be
granted per file through the file picker.

### 6.4 Host integration

| Target | Technology |
|---|---|
| Wayland | Wayland protocol |
| X11 | X11 socket (including Xwayland) |
| File picker | XDG Desktop Portal |
| Notifications | Desktop Notifications |
| Audio | PipeWire |
| Device access | Portal / udev integration |
| IPC | D-Bus |

Wayland is preferred; X11 is supported including Xwayland.

Normative details: [`execution.md`](../specification/execution.md),
[`permissions.md`](../specification/permissions.md).

---

## 7. Storage Architecture

### 7.1 Content-addressed storage

File content is hashed and the hash is the object identifier. SHA-256 is used in the
initial specification. Deduplication is **per file** in storage: identical file
content in any layer, package, or version resolves to the same content object.
Layers remain the unit of transfer and verification.

```
/var/lib/veyra/                      ~/.local/share/veyra/
├── objects/sha256/                  ├── objects/sha256/
├── applications/                    ├── applications/
│   └── org.example.Editor/          │   └── org.example.Editor/
│       ├── current                  │       ├── current
│       └── deployments/             │       └── deployments/
│           ├── 1.0.0/               │           ├── 1.0.0/
│           └── 1.1.0/               │           └── 1.1.0/
├── runtimes/                        ├── runtimes/
│   └── org.veyra.Platform/          │   └── org.veyra.Platform/
│       ├── 1.0/                     │       ├── 1.0/
│       └── 2.0/                     │       └── 2.0/
├── repositories/                    ├── repositories/
└── state/                           └── state/
```

System and user scopes are separate, so applications can be installed without root.
In the specification documents, `<scope>` refers to either
`/var/lib/veyra/` (system) or `~/.local/share/veyra/` (user).

### 7.2 Atomic deployment

Updates never modify an existing deployment in place.

```
Current 1.0.0 → Download 1.1.0 → Verify hash & signature → Prepare new deployment
→ Switch current reference → 1.1.0 active
```

If any step fails, the previous deployment remains active. This prevents partial
updates and enables rollback.

### 7.3 Garbage collection

Unreferenced objects may be reclaimed automatically. Objects that are in use by an
installed application, an installed Runtime, a rollback target, or any other
reference are never collected. Reference relationships are checked before deletion.

---

## 8. Repository Architecture

Veyra supports official, community, private, and local repositories.

- **Distribution protocol:** OCI Distribution API.
- **Local storage format:** OCI Image Layout.
- **Trust:** The Update Framework (TUF).

Veyra does not treat an OCI image as an application directly. Veyra manifests and
permission metadata are attached to OCI artifacts or image configurations.

### 8.1 Repository types

| Type | Description |
|---|---|
| Official | Operated by the Veyra project |
| Community | Operated by a community |
| Private | Operated by an individual or organization |
| Local | A local directory |

### 8.2 Repository security

TUF provides four roles:

| Role | Responsibility |
|---|---|
| Root | Trusted keys and their authority |
| Targets | Distributed targets and their hashes |
| Snapshot | Metadata consistency |
| Timestamp | Freshness |

Veyra adds the following policies:

- Ed25519 is the primary signature algorithm.
- Root keys are kept offline.
- Each repository has an independent trust configuration.
- Key rotation and revocation are supported.
- Unsigned packages are not installable through normal operations.

---

## 9. Package Manager and CLI

The command is `veyr`.

### 9.1 Commands

| Command | Function |
|---|---|
| `veyr install` | Install an application |
| `veyr remove` | Remove an application |
| `veyr update` | Update an application |
| `veyr upgrade` | Update all applications |
| `veyr run` | Run an application |
| `veyr search` | Search repositories |
| `veyr info` | Show application information |
| `veyr list` | List installed applications |
| `veyr rollback` | Roll back to a previous deployment |
| `veyr verify` | Verify a package or installation |
| `veyr gc` | Remove unreferenced objects |

Runtime commands:

```
veyr runtime list
veyr runtime install org.veyra.Platform
veyr runtime info org.veyra.Platform
veyr runtime remove org.veyra.Platform
```

Repository commands:

```
veyr repo list
veyr repo add https://example.org/repo
veyr repo remove example
veyr repo refresh
```

Execution mode selection:

```
veyr run org.example.Editor
veyr run --mode sandbox org.example.Editor
veyr run --mode portable org.example.Editor
```

Sandbox is the default.

### 9.2 Distribution paths

| Path | Form | Example |
|---|---|---|
| Standalone | `.vapp` or `.vapply` file | `veyr run ./editor.vapp` |
| Repository | Installable package from a repository | `veyr install org.example.Editor` |
| Direct | Installable package from a URL | `veyr install https://example.org/editor.vapply` |

### 9.3 Update policy

| Setting | Behavior |
|---|---|
| Manual | Updates only when requested |
| Notify | Notifies when an update is available (**default**) |
| Scheduled | Updates at a configured time |
| Automatic | Updates automatically |

### 9.4 Installation scope

```
veyr install org.example.Editor              # user scope
sudo veyr install --system org.example.Editor # system scope
```

System scope uses a dedicated privileged helper; the CLI itself does not run as root.

---

## 10. Compatibility Model

### 10.1 Distribution compatibility

Veyra does not depend on the host's `/usr/lib` or `/lib`; it uses its own Runtime.
Non-FHS distributions such as NixOS and Guix are first-class test targets. Host
support is still required for Bubblewrap, kernel features, and desktop integration.

Initial target distributions: Debian, Ubuntu, Fedora, Arch Linux, openSUSE, Gentoo,
GNU Guix, NixOS.

### 10.2 Compatibility levels

| Level | Name | Content |
|---|---|---|
| L1 | Core | Package management, Runtime, CLI |
| L2 | Desktop | Wayland, X11, Audio, D-Bus |
| L3 | Full | Sandbox, GPU, Portal, all features |

Compatibility is evaluated per feature, not per distribution as a whole. A
distribution where the CLI and Runtime work but GPU integration does not is not
Full-compatible.

---

## 11. Security Model

### 11.1 Threats and mitigations

| Threat | Mitigation |
|---|---|
| Tampered application | Hash + signature |
| Malicious repository | TUF |
| Compromised distribution server | TUF, offline root keys |
| Malicious application accessing the host | Sandbox |
| Privilege escalation | Seccomp + Landlock |
| Failed update | Atomic deployment |
| Replay of old signed metadata | TUF version and expiration |
| Dependency confusion | Content-addressed storage, pinned Runtime dependencies |

### 11.2 Normative rules

1. A package that fails signature verification is not installed.
2. Unknown permissions are never implicitly granted.
3. Runtime dependencies are pinned.
4. Application data and executable content are separated.
5. The privileged helper's API is minimal.
6. If the sandbox cannot be used, the user is told explicitly.

The full threat model is in [`threat-model.md`](../security/threat-model.md).

---

## 12. Specification Map

| Document | Status | Normative content |
|---|---|---|
| [`package-format.md`](../specification/package-format.md) | v0.1 | VAPP container, package kinds, layers, checksums, signatures |
| [`manifest.md`](../specification/manifest.md) | v0.1 | Application manifest schema, required/optional fields, validation |
| [`runtime.md`](../specification/runtime.md) | v0.1 | Runtime identity, ABI, modules, profiles, dependencies, resolution |
| [`execution.md`](../specification/execution.md) | v0.1 | Sandbox and Portable engines, host integration, per-mechanism security state |
| [`permissions.md`](../specification/permissions.md) | v0.1 | Permission categories, states, profiles, presentation |
| [`repository.md`](../specification/repository.md) | v0.1 | OCI distribution, TUF trust, repository metadata |
| [`threat-model.md`](../security/threat-model.md) | v0.1 | Assets, adversaries, trust boundaries, mitigations |

### 12.1 Conformance language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in RFC 2119 and RFC 8174.

### 12.2 Versioning of the specification

The specification version is independent of any implementation version. A
specification version is `MAJOR.MINOR`. Breaking changes require a major version
increment; clarifications and additive changes use a minor increment.

---

## 13. Development Roadmap

| Phase | Deliverable | Contents |
|---|---|---|
| 1 | Specification v0.1 | VAPP, Manifest, Runtime, Execution, Permissions, Repository |
| 2 | Core Package Manager | Rust CLI, VAPP reader, manifest parser, installer, remover, verifier |
| 3 | Runtime System | Runtime installer, resolver, versioning, shared storage, dependencies |
| 4 | Execution Engine | Portable execution, Bubblewrap integration, namespaces, permissions, Wayland/X11 |
| 5 | Repository Infrastructure | OCI registry integration, repository metadata, TUF, differential updates, atomic deployment |
| 6 | Developer Ecosystem | SDK, build tool, documentation, GUI manager, official repository |

### 13.1 MVP completion criteria

The MVP is complete when the following sequence works using local packages only:

```
veyr install ./hello-world.vapply
veyr runtime list
veyr run org.example.HelloWorld
veyr verify org.example.HelloWorld
veyr remove org.example.HelloWorld
```

Repositories and differential updates are added after the MVP.

---

## 14. Technical Baseline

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

### 14.1 Open decisions

| Item | Recommendation | Status |
|---|---|---|
| `.vapp` container | TAR + Zstandard | Proposed |
| Runtime base ABI | glibc-based | Proposed |
| Installation model | Rootless by default, system optional | Proposed |
| Sandbox role | Default execution mode | Proposed |
| `.vapp` vs OCI | `.vapp` is the user-facing distribution format; OCI is the internal repository and content distribution substrate | Proposed |
