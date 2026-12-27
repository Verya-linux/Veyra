# Veyra Runtime Specification

**Version:** 0.1
**Status:** Proposed
**Date:** 2026-12-27
**License:** Apache-2.0

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Scope

This specification defines Runtime identity, the Runtime ABI, Runtime modules and
profiles, Runtime dependencies, versioning and compatibility, and resolution rules.

It does not define the application manifest (`manifest.md`) or the sandbox
(`execution.md`).

---

## 2. Runtime Model

A Runtime is an independently installed, versioned userland that provides the
libraries and tools an application needs. Runtimes are:

- **Shared** — one installed copy serves many applications.
- **Versioned** — multiple versions may be installed side by side.
- **Immutable** — an installed Runtime version is never modified in place.
- **Modular** — composed of modules, so only required components are fetched.

---

## 3. Runtime Identity

### 3.1 Identifier

- A Runtime ID **MUST** be a reverse-DNS name, at least two dot-separated labels,
  each matching `[A-Za-z][A-Za-z0-9_-]*`.
- A Runtime ID **MUST NOT** change after publication.

### 3.2 Version

- A Runtime version **MUST** be `MAJOR.MINOR` or `MAJOR.MINOR.PATCH`.
- A Runtime version **MUST NOT** be reused for different content.

### 3.3 Runtime descriptor (`manifests/runtime.json`)

```json
{
  "schema": "org.veyra.runtime.v1",
  "runtime": "org.veyra.Platform",
  "version": "1.0",
  "abi": {
    "family": "veyra-linux",
    "revision": 1,
    "libc": "glibc",
    "minimum_glibc": "2.31"
  },
  "modules": ["base", "graphics", "desktop"],
  "module_abi": {
    "graphics": { "family": "veyra-linux-graphics", "revision": 1 }
  },
  "host_requirements": {
    "gpu_drivers": [
      { "interface": "vulkan", "min_version": "1.2", "max_version": "1.4" },
      { "interface": "opengl", "min_version": "4.5" }
    ]
  },
  "dependencies": []
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.runtime.v1` |
| `runtime` | string | **MUST** | Runtime identifier |
| `version` | string | **MUST** | Runtime version |
| `abi` | object | **MUST** | ABI identity (Section 4) |
| `modules` | array of string | **MUST** | Modules included in this Runtime |
| `module_abi` | object | **MAY** | Per-module ABI identities (Section 4.3) |
| `host_requirements` | object | **MAY** | Host interface requirements (Section 4.5) |
| `dependencies` | array of object | **MAY** | Runtime dependencies (Section 6) |

---

## 4. Runtime ABI

### 4.1 ABI object

| Field | Type | Required | Description |
|---|---|---|---|
| `family` | string | **MUST** | ABI family; `veyra-linux` in v0.1 |
| `revision` | integer | **MUST** | ABI revision; incremented on ABI change |
| `libc` | string | **MUST** | C library; `glibc` in v0.1 |
| `minimum_glibc` | string | **MUST** | Minimum glibc version provided |

### 4.2 ABI compatibility

Two Runtimes are ABI-compatible when:

- `family` is equal, and
- `revision` is equal, and
- `libc` is equal.

A Runtime with a higher `revision` **MUST NOT** be assumed compatible with an
application built for a lower revision unless the Runtime declares an explicit
compatibility range.

### 4.3 Module ABI

Each module **MAY** declare its own ABI identity. Module ABI versions are
independent of the Runtime ABI and of other modules.

```json
{
  "name": "graphics",
  "abi": {
    "family": "veyra-linux-graphics",
    "revision": 2,
    "compatible_revisions": [1, 2]
  }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | **MUST** | Module name |
| `abi.family` | string | **MUST** if `abi` present | Module ABI family |
| `abi.revision` | integer | **MUST** if `abi` present | Module ABI revision |
| `abi.compatible_revisions` | array of integer | **MAY** | Revisions this module remains compatible with |

- A module without an `abi` object inherits the Runtime ABI.
- Two modules are compatible when their `abi.family` values differ, or when both
  `family` and `revision` are equal.
- A module ABI revision **MUST** be incremented when the module's public ABI
  changes.
- `compatible_revisions` expresses a compatibility range as an explicit set of
  revisions. When omitted, it defaults to `[revision]` (exact match only).
- `compatible_revisions` **MUST** contain `revision` and **MUST NOT** contain
  duplicates.
- A module with `revision: 2` and `compatible_revisions: [1, 2]` is compatible
  with an application built against revision 1 or 2.
- An application that requires a specific module ABI **MAY** declare it in its
  manifest's `runtime.modules` as `name@revision`; a plain `name` means any
  revision compatible with the Runtime ABI.
- A module requirement `name@revision` is satisfied when the installed module's
  `revision` equals the requested revision or the requested revision appears in
  `compatible_revisions`.
- `compatible_revisions` **MUST** be an explicit set of integers; ranges and
  wildcards are not defined for module ABI in v0.1.

### 4.4 Host boundary

The Runtime provides the userland. The host provides:

| Interface | Provided by |
|---|---|
| Linux kernel ABI | Host kernel |
| GPU drivers | Host |
| Wayland / X11 | Host |
| D-Bus | Host |
| Audio subsystem | Host |
| Input devices | Host |

The Runtime **MUST NOT** bundle kernel modules or GPU drivers. The Runtime's
graphics libraries **MUST** be compatible with the host GPU driver ABI; this
compatibility is checked at execution time and reported to the user.

### 4.5 Host GPU driver compatibility

A Runtime that includes a `graphics` module **MUST** declare the host GPU driver
interfaces it supports:

```json
{
  "host_requirements": {
    "gpu_drivers": [
      { "interface": "vulkan", "min_version": "1.2", "max_version": "1.4" },
      { "interface": "opengl", "min_version": "4.5" },
      { "interface": "egl", "min_version": "1.5" }
    ],
    "gpu_capabilities": ["compute", "present", "video-decode"]
  }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `host_requirements.gpu_drivers` | array of object | **MAY** | Supported host GPU driver interfaces |
| `gpu_drivers[].interface` | string | **MUST** | `vulkan`, `opengl`, or `egl` |
| `gpu_drivers[].min_version` | string | **MUST** | Minimum supported interface version |
| `gpu_drivers[].max_version` | string | **MAY** | Maximum tested interface version |
| `host_requirements.gpu_capabilities` | array of string | **MAY** | Required GPU capability set |

- A Runtime **MAY** declare multiple entries for the same interface to express
  disjoint supported ranges.
- At execution time, Veyra **MUST** query the host's driver interface versions and
  check them against this list.
- If the host driver is outside every declared range, GPU access **MUST NOT** be
  granted silently; the user **MUST** be told that GPU acceleration is unavailable
  or unsupported.
- A Runtime **MUST NOT** assume a specific vendor driver; compatibility is
  expressed only in terms of standard interfaces.

#### GPU capability set

`gpu_capabilities` is the primary compatibility declaration. Interface versions
are a secondary, more precise check.

| Capability | Meaning |
|---|---|
| `compute` | General-purpose GPU compute |
| `present` | On-screen presentation |
| `video-decode` | Hardware video decoding |
| `video-encode` | Hardware video encoding |

- A Runtime that declares `gpu_capabilities` **MUST** have all listed capabilities
  available on the host for GPU access to be granted.
- A host capability **MUST** be determined from the host's driver interfaces, not
  assumed from the driver vendor.
- If `gpu_capabilities` is absent, the Runtime is treated as requiring `present`
  only.
- If `gpu_drivers` is also present, both checks **MUST** pass.
- An unknown capability name **MUST** be rejected at validation time.
- The capability set is closed in v0.1: publishers **MUST NOT** define custom
  capability names. Adding a capability requires a specification revision.

---

## 5. Modules and Profiles

### 5.1 Modules

A Runtime is composed of named modules. Each module is an independently fetchable
content unit.

| Module | Contents |
|---|---|
| `base` | libc, core libraries, basic utilities |
| `graphics` | OpenGL, Vulkan loader |
| `desktop` | GTK, Qt, desktop integration |
| `media` | GStreamer, codecs |

Additional module names **MAY** be defined by a Runtime publisher.

### 5.2 Profiles

A **profile** is a named, ABI-consistent combination of modules.

```json
{
  "profile": "desktop",
  "modules": ["base", "graphics", "desktop"]
}
```

- An application **MAY** request a profile instead of listing modules.
- A profile **MUST** resolve to a set of modules that are mutually ABI-compatible.
- A Runtime publisher **MUST** validate that every published profile is
  ABI-consistent.

### 5.3 Minimal installation

- Installing a Runtime **MUST** install its `base` module.
- Other modules **MUST** be fetched only when required by an application or
  explicitly requested.
- An application **MUST NOT** be required to download modules it does not use.

---

## 6. Runtime Dependencies

### 6.1 Dependency object

```json
{
  "runtime": "org.veyra.Platform",
  "version": "1.0",
  "modules": ["base"]
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `runtime` | string | **MUST** | Dependency Runtime ID |
| `version` | string | **MUST** | Version requirement |
| `modules` | array of string | **MAY** | Required modules of the dependency |

### 6.2 Rules

- Runtime dependencies **MUST** be acyclic. A package or repository that declares a
  cycle **MUST** be rejected.
- A dependency version requirement **MUST** use the version range syntax in
  Section 7.1.
- Runtime dependencies **MUST** be pinned in the resolved deployment so that a
  later Runtime update cannot change what an application runs against.
- Identical Runtime content **MUST** be stored once and shared across applications.

### 6.3 Example dependency graph

```
org.veyra.Platform.GTK
    └── org.veyra.Platform
            └── org.veyra.Platform.Base
```

---

## 7. Versioning and Compatibility

| Change | Compatibility |
|---|---|
| Patch | Backward compatible |
| Minor | Backward compatible |
| Major | ABI change permitted |
| Security update | ABI preserved wherever possible |

- A patch or minor release **MUST NOT** remove or change the signature of a
  public symbol.
- A major release **MAY** change the ABI and **MUST** use a new `revision` if the
  ABI changes.
- A security update **SHOULD** preserve the ABI; if it cannot, it **MUST** be
  released as a new major version.

### 7.1 Version range syntax

Version requirements use a restricted subset of Semantic Version ranges. The
following forms are defined; any other form **MUST** be rejected.

| Form | Meaning |
|---|---|
| `1.2.3` or `=1.2.3` | Exactly `1.2.3` |
| `^1.2.3` | `>=1.2.3` and `<2.0.0` (same major) |
| `^0.2.3` | `>=0.2.3` and `<0.3.0` (same minor when major is 0) |
| `~1.2.3` | `>=1.2.3` and `<1.3.0` (same minor) |
| `>=1.2.3` | At least `1.2.3` |
| `>1.2.3` | Greater than `1.2.3` |
| `<=1.2.3` | At most `1.2.3` |
| `<1.2.3` | Less than `1.2.3` |
| `!=1.2.3` | Any version except `1.2.3` |
| `A B` (space-separated) | Both `A` and `B` (logical AND) |

Rules:

- A two-component version (`MAJOR.MINOR`) **MUST** be normalized to
  `MAJOR.MINOR.0` before evaluation.
- Pre-release versions **MUST NOT** match a range unless the range explicitly
  names the same pre-release version.
- Build metadata **MUST** be ignored when evaluating a range.
- A range **MUST NOT** be empty; a requirement that matches no version is invalid.
- A range **MAY** contain a logical OR (`||`). `A || B` matches when `A` or `B`
  matches. `||` has lower precedence than the space-separated AND.
- A range **MAY** contain exclusion (`!=`). `!=1.2.3` matches any version other
  than `1.2.3`; it **MUST** be combined with another comparator to be meaningful
  (for example, `^1.2.3 !=1.2.5`).
- A requirement **MUST** be a single string; an array of requirements is not
  defined in v0.1.
- Wildcard comparators (`1.2.x`, `1.*`) are **NOT** defined in v0.1; a requirement
  containing a wildcard **MUST** be rejected.
- Example: `^1.2.3 || ~2.0.0` matches `1.2.3` through `1.x` and `2.0.x`.
- Example: `^1.2.3 !=1.2.5` matches `1.2.3` through `1.x` except `1.2.5`.

---

## 8. Resolution

### 8.1 Resolution inputs

- The application manifest's `runtime` object.
- Installed Runtimes and their descriptors.
- Available Runtimes from configured repositories.

### 8.2 Resolution rules

1. If the application requests `mode: "bundled"`, the bundled Runtime **MUST** be
   used; no external Runtime is required.
2. If the application requests `mode: "shared"`, the resolver **MUST** select an
   installed Runtime matching `id` and `version`.
3. If no installed Runtime matches, the resolver **MAY** fetch a matching Runtime
   from a configured repository, subject to the user's policy.
4. If multiple candidates match, the resolver **MUST** prefer the highest version
   within the requested compatible range.
5. If no candidate matches, resolution **MUST** fail with a diagnostic naming the
   missing Runtime and version.
6. The resolved Runtime set **MUST** be recorded in the deployment and **MUST NOT**
   change until the application is updated or the user explicitly re-resolves.

### 8.3 Runtime-less fallback

If a Shared Runtime is not installed and cannot be fetched, and the package
contains a bundled Runtime, the resolver **MAY** fall back to the bundled Runtime.
The fallback **MUST** be reported to the user.

---

## 9. Storage Layout

```
<scope>/runtimes/<runtime-id>/
├── <version>/
│   ├── descriptor.json
│   ├── modules/
│   │   ├── base/
│   │   ├── graphics/
│   │   └── desktop/
│   └── files.json
└── current -> <version>
```

- Each installed Runtime version is immutable.
- `current` is a reference for convenience only; applications **MUST** pin an
  explicit version.
- Removing a Runtime version that is referenced by an installed application
  **MUST** fail unless the user forces removal, in which case affected applications
  are reported.

---

## 10. Conformance

An implementation conforms to this specification if it:

1. Validates Runtime descriptors against Section 3.3.
2. Enforces ABI compatibility per Section 4.2.
3. Rejects cyclic Runtime dependencies.
4. Pins resolved Runtime versions in deployments.
5. Fetches only required modules.
6. Reports missing or incompatible Runtimes with a specific diagnostic.

---

## 11. Decisions

- Module ABI compatibility is expressed as an explicit set of revisions
  (`compatible_revisions`); ranges are not defined.
- GPU compatibility is expressed primarily as a closed capability set
  (`gpu_capabilities`), with interface version ranges as a secondary check.
- Version ranges support `!=` exclusion and `||` disjunction, but not wildcard
  comparators.
