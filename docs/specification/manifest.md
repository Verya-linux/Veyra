# Veyra Manifest Specification

**Version:** 0.1
**Status:** Proposed
**Date:** 2026-12-27
**License:** Apache-2.0

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Scope

This specification defines the Veyra application manifest (`manifests/application.json`),
its required and optional fields, type constraints, validation rules, and the
handling of unknown fields.

The Runtime manifest (`manifests/runtime.json`) is defined in `runtime.md`. The
permission declaration format is defined in `permissions.md`.

---

## 2. Encoding and Parsing

- The manifest **MUST** be a UTF-8 encoded JSON document.
- The manifest **MUST NOT** contain duplicate object keys.
- Numbers **MUST** be finite; `NaN` and `Infinity` are invalid.
- The manifest **MUST** be a JSON object at the top level.

### 2.1 Unknown fields

- Unknown fields in any object **MUST** be ignored by readers, except where a
  section of this specification states otherwise.
- Unknown fields **MUST** be preserved by tools that rewrite a manifest.
- A reader **MUST NOT** infer behavior from an unknown field.

### 2.2 Schema version

Every manifest **MUST** contain a `schema` field. A reader **MUST** reject a
manifest whose `schema` it does not support. The v0.1 schema identifier is:

```
org.veyra.application.v1
```

---

## 3. Manifest Structure

```json
{
  "schema": "org.veyra.application.v1",
  "id": "org.example.Editor",
  "name": "Example Editor",
  "version": "1.0.0",
  "description": "Example text editor",

  "architecture": ["x86_64", "aarch64"],

  "runtime": {
    "id": "org.veyra.Platform",
    "version": "1.0",
    "mode": "shared"
  },

  "execution": {
    "default": "sandbox",
    "supported": ["sandbox", "portable"]
  },

  "entrypoint": {
    "command": "bin/editor",
    "arguments": []
  },

  "permissions": {
    "network": { "internet": "ask", "local_network": "deny" },
    "filesystem": [],
    "devices": { "camera": "deny", "usb": "deny", "gpu": "ask" },
    "display": { "wayland": "allow", "x11": "ask" }
  }
}
```

---

## 4. Top-Level Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.application.v1` |
| `id` | string | **MUST** | Application identifier, reverse-DNS |
| `name` | string | **MUST** | Human-readable application name |
| `version` | string | **MUST** | Semantic Version |
| `description` | string | **SHOULD** | Short description, at most 256 characters |
| `architecture` | array of string | **MUST** | Supported architecture identifiers; at least one |
| `runtime` | object | **MUST** | Runtime requirement (Section 6) |
| `execution` | object | **MUST** | Execution modes (Section 7) |
| `entrypoint` | object | **MUST** | Entry command (Section 8) |
| `permissions` | object | **MUST** | Declared permissions (Section 9) |
| `metadata` | object | **MAY** | Additional descriptive metadata |
| `desktop` | object | **MAY** | Desktop integration declarations |
| `update` | object | **MAY** | Update policy hints |

A reader **MUST** reject a manifest missing any **MUST** field.

---

## 5. Field Constraints

### 5.1 `id`

- **MUST** be a reverse-DNS name: at least two dot-separated labels.
- Each label **MUST** match `[A-Za-z][A-Za-z0-9_-]*`.
- **MUST** be at most 255 characters.
- **MUST** be identical in `vapp.json` and `manifests/application.json`.
- **MUST NOT** change after publication. A new ID is required for a different
  application.

### 5.2 `name`

- **MUST** be non-empty and at most 128 characters.
- **MUST** be valid UTF-8.
- **SHOULD** be the name shown to users.

### 5.3 `version`

- **MUST** be a valid Semantic Version 2.0.0 string: `MAJOR.MINOR.PATCH`, with
  optional pre-release and build metadata.
- **MUST** be identical in `vapp.json` and `manifests/application.json`.
- **MUST NOT** be reused for different content under the same `id`.

### 5.4 `architecture`

- **MUST** contain at least one identifier from the table below.
- **MUST NOT** contain duplicates.
- A package **MUST** provide content for every architecture it declares.

| Identifier | CPU |
|---|---|
| `x86_64` | AMD64 / Intel 64 |
| `aarch64` | ARM64 |
| `riscv64` | RISC-V 64-bit (planned) |
| `armv7` | ARM 32-bit (planned) |

### 5.5 `description`

- **SHOULD** be at most 256 characters.
- **MAY** be omitted.

---

## 6. `runtime`

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | **MUST** | Runtime identifier, reverse-DNS |
| `version` | string | **MUST** | Runtime version requirement (range syntax in `runtime.md`, Section 7.1) |
| `mode` | string | **MUST** | `shared`, `bundled`, or `hybrid` |
| `modules` | array of string | **MAY** | Required Runtime modules |
| `profile` | string | **MAY** | Named Runtime profile |

- `mode: "shared"` **MUST** reference an installed Runtime; the package **MUST NOT**
  contain Runtime layers.
- `mode: "bundled"` **MUST** contain the Runtime layers it needs; the `id` and
  `version` identify the bundled Runtime.
- `mode: "hybrid"` **MUST** list bundled and referenced modules separately.

Runtime resolution rules are defined in `runtime.md`.

---

## 7. `execution`

| Field | Type | Required | Description |
|---|---|---|---|
| `default` | string | **MUST** | Default execution mode: `sandbox` or `portable` |
| `supported` | array of string | **MUST** | Modes the application supports; at least one |

- `default` **MUST** be an element of `supported`.
- `supported` **MUST NOT** contain duplicates.
- `sandbox` **SHOULD** be the default. A manifest with `default: "portable"` **MUST**
  provide a reason in `metadata.execution_reason`.
- A user **MAY** override the default with `veyr run --mode`, subject to the modes
  listed in `supported`.

---

## 8. `entrypoint`

| Field | Type | Required | Description |
|---|---|---|---|
| `command` | string | **MUST** | Path to the executable, relative to the application root |
| `arguments` | array of string | **MAY** | Default arguments |
| `name` | string | **MAY** | Entrypoint name; `default` if omitted |
| `description` | string | **MAY** | Human-readable description |

- `command` **MUST** be a relative path without `..` components.
- `command` **MUST** refer to an executable file in the `application` layer.
- `arguments` **MUST NOT** contain NUL bytes.

### 8.1 Argument expansion

An argument **MAY** contain the following variables. No other variable syntax is
expanded.

| Variable | Expands to |
|---|---|
| `${APP_ROOT}` | Absolute path of the application root inside the sandbox |
| `${APP_DATA}` | Absolute path of the application's writable data directory |
| `${APP_ID}` | Application ID |
| `${APP_VERSION}` | Application version |

- A variable **MUST** be written as `${NAME}`; bare `$NAME` **MUST NOT** be
  expanded.
- An unknown variable **MUST** cause validation to fail.
- Expansion **MUST** occur after the sandbox filesystem is constructed, so the
  expanded paths refer to the sandbox view.
- Expanded values **MUST NOT** be re-parsed for further variables.
- Host environment variables **MUST NOT** be expanded. Only the variables in the
  table above are available.
- A manifest **MUST NOT** declare its own variables.
- A small allowlist of host environment variables is **NOT** defined in v0.1;
  adding one requires a specification revision.

### 8.2 Multiple entrypoints

An application **MAY** declare additional entrypoints in `entrypoints`:

```json
{
  "entrypoint": { "command": "bin/editor" },
  "entrypoints": [
    { "name": "new-window", "command": "bin/editor", "arguments": ["--new-window"] },
    { "name": "cli", "command": "bin/editor-cli" }
  ]
}
```

- `entrypoints` **MUST** be an array of objects with the same fields as
  `entrypoint`, plus an optional `permissions` object.
- Each entrypoint **MUST** have a unique `name`.
- An entrypoint named `default` **MUST NOT** appear in `entrypoints`; the
  `entrypoint` object is the default.
- A user **MAY** select an entrypoint with `veyr run --entrypoint <name>`.
- An unknown entrypoint name **MUST** fail with a diagnostic listing valid names.

#### Per-entrypoint permissions

An entrypoint **MAY** declare a `permissions` object that narrows the
application's permissions for that entrypoint.

- The entrypoint's `permissions` **MUST** use the same schema as the top-level
  `permissions` object.
- An entrypoint **MUST NOT** grant a permission that the top-level `permissions`
  object does not declare.
- An entrypoint **MUST NOT** widen a permission: if the top-level state is
  `deny`, the entrypoint **MUST NOT** set `allow` or `ask`.
- When an entrypoint omits `permissions`, it inherits the top-level permissions.
- When an entrypoint declares `permissions`, the effective permission set is the
  intersection of the top-level set and the entrypoint set, with the more
  restrictive state winning (`deny` > `ask` > `allow`).
- The effective permission set for the selected entrypoint **MUST** be displayed
  before execution.
- An entrypoint **MUST NOT** declare a permission that is absent from the
  top-level `permissions` object; per-entrypoint permissions only narrow, never
  add. Adding permissions requires a new top-level declaration and user approval.

---

## 9. `permissions`

The `permissions` object declares the application's requested access. Its full
schema is defined in `permissions.md`.

- `permissions` **MAY** be omitted. An omitted `permissions` object **MUST** be
  treated as all-deny.
- When present, `permissions` **MUST** contain the keys `network`, `filesystem`,
  `devices`, and `display`.
- Each permission state **MUST** be one of `allow`, `deny`, or `ask`.
- A permission not declared **MUST** be treated as `deny`.
- Unknown permission names **MUST NOT** be granted implicitly.
- The `permissions` object in the manifest **MUST** agree with
  `metadata/permissions.json` when that file is present.

### 9.1 Omission and `metadata/permissions.json`

- If `permissions` is omitted and `metadata/permissions.json` is absent, the
  application has no permissions (all-deny).
- If `permissions` is omitted and `metadata/permissions.json` is present, the
  manifest **MUST** be rejected: the two sources would disagree about the
  declared permissions.
- If `permissions` is present and `metadata/permissions.json` is absent, the
  manifest's `permissions` object is authoritative.
- If both are present, they **MUST** be semantically equal; a mismatch **MUST**
  cause validation to fail.
- `metadata/permissions.json` is **NOT** deprecated in v0.1; it remains a
  supported declaration source for tools that read permissions without parsing
  the manifest.

---

## 10. Optional Objects

### 10.1 `metadata`

Free-form descriptive metadata. Known keys:

| Key | Type | Description |
|---|---|---|
| `homepage` | string | Project URL |
| `license` | string | SPDX license expression |
| `maintainer` | string | Maintainer contact |
| `execution_reason` | string | Reason for a non-sandbox default |
| `categories` | array of string | Freedesktop categories |

### 10.2 `desktop`

| Field | Type | Description |
|---|---|---|
| `entry` | string | Path to a `.desktop` file in the package |
| `icon` | string | Path to an icon in the package |
| `mime_types` | array of string | MIME types handled |

### 10.3 `update`

| Field | Type | Description |
|---|---|---|
| `policy` | string | `manual`, `notify`, `scheduled`, or `automatic` |
| `channel` | string | Update channel name |

An `update` object is a hint only. The effective policy is controlled by the user.

### 10.4 `resources`

Optional resource limits enforced with cgroups v2 (`execution.md` Section 7).

| Field | Type | Description |
|---|---|---|
| `memory_max_bytes` | integer | Maximum memory in bytes (`memory.max`) |
| `pids_max` | integer | Maximum number of processes (`pids.max`) |
| `cpu_max_percent` | integer | CPU quota as a percentage of one CPU (100 = one full core) |

- A limit that is absent is not enforced.
- If cgroups v2 is unavailable, the limits **MUST NOT** be silently dropped; the
  reduced security state **MUST** be reported.

---

## 11. Validation

A conforming reader **MUST** validate a manifest in this order:

1. Parse JSON and reject duplicate keys.
2. Check `schema`.
3. Check all **MUST** fields are present.
4. Check field types and constraints in Section 5.
5. Check `runtime`, `execution`, `entrypoint`, and `permissions` constraints.
6. Check consistency with `vapp.json` (`id`, `version`, `architecture`).

A manifest that fails validation **MUST NOT** be installed or executed.

---

## 12. Example: Minimal Manifest

```json
{
  "schema": "org.veyra.application.v1",
  "id": "org.example.HelloWorld",
  "name": "Hello World",
  "version": "1.0.0",
  "architecture": ["x86_64"],
  "runtime": {
    "id": "org.veyra.Platform",
    "version": "1.0",
    "mode": "shared"
  },
  "execution": {
    "default": "sandbox",
    "supported": ["sandbox"]
  },
  "entrypoint": {
    "command": "bin/hello"
  },
  "permissions": {
    "network": { "internet": "deny", "local_network": "deny" },
    "filesystem": [],
    "devices": { "camera": "deny", "usb": "deny", "gpu": "deny" },
    "display": { "wayland": "deny", "x11": "deny" }
  }
}
```

---

## 13. Conformance

An implementation conforms to this specification if it:

1. Validates every **MUST** constraint in Sections 4–9.
2. Ignores unknown fields without inferring behavior.
3. Preserves unknown fields when rewriting a manifest.
4. Rejects manifests with an unsupported `schema`.
5. Reports validation failures with the failing field path.

---

## 14. Decisions

- Only the sandbox variables in Section 8.1 are expanded; host environment
  variables are not available in v0.1.
- Per-entrypoint permissions may only narrow the top-level permission set; they
  cannot add permissions.
- `metadata/permissions.json` remains supported and must agree with the manifest
  when both are present.
