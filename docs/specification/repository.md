# Veyra Repository Specification

**Version:** 0.1
**Status:** Proposed
**Date:** 2026-12-27
**License:** Apache-2.0

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Scope

This specification defines repository types, the OCI-based distribution protocol,
repository metadata, TUF-based trust, and the rules for adding, refreshing, and
removing repositories.

Package content is defined in `package-format.md`. Application metadata is defined
in `manifest.md`.

---

## 2. Repository Types

| Type | Description | Trust anchor |
|---|---|---|
| `official` | Operated by the Veyra project | Veyra root keys |
| `community` | Operated by a community | Repository root keys |
| `private` | Operated by an individual or organization | Repository root keys |
| `local` | A local directory | Local configuration |

- A repository **MUST** have a unique name within a scope.
- A repository **MUST** have an independent trust configuration.
- No repository type is privileged by the client; `official` is a label, not an
  implicit trust grant.

---

## 3. Distribution Protocol

### 3.1 OCI Distribution

- Repositories **MUST** serve content using the OCI Distribution API.
- Multi-architecture packages **MUST** use the OCI Image Index.
- Veyra manifests and permission metadata **MUST** be attached to OCI artifacts or
  image configurations; an OCI image **MUST NOT** be treated as a Veyra application
  without a Veyra manifest.

### 3.2 Local layout

A local repository **MUST** use the OCI Image Layout:

```
repository/
├── oci-layout
├── index.json
├── blobs/
│   └── sha256/
└── veyra/
    └── metadata/
        ├── repository.json
        └── catalog.json
```

- `oci-layout` and `index.json` **MUST** conform to the OCI Image Layout
  specification.
- The `veyra/` directory **MUST NOT** conflict with OCI-defined paths.

### 3.3 Media types

| Media type | Content |
|---|---|
| `application/vnd.veyra.package.v1+json` | Veyra package descriptor |
| `application/vnd.veyra.layer.tar+zstd` | Package layer |
| `application/vnd.veyra.manifest.v1+json` | Application manifest |
| `application/vnd.veyra.permissions.v1+json` | Permission declaration |
| `application/vnd.veyra.repository.v1+json` | Repository metadata |

---

## 4. Repository Metadata

### 4.1 `repository.json`

```json
{
  "schema": "org.veyra.repository.v1",
  "name": "example",
  "type": "community",
  "description": "Example community repository",
  "homepage": "https://example.org",
  "priority": 50,
  "tuf": {
    "root": "https://example.org/tuf/root.json",
    "mirrors": []
  },
  "federation": {
    "discovery": "https://example.org/.well-known/veyra-federation.json"
  }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.repository.v1` |
| `name` | string | **MUST** | Repository name, unique within a scope |
| `type` | string | **MUST** | `official`, `community`, `private`, or `local` |
| `description` | string | **MAY** | Human-readable description |
| `homepage` | string | **MAY** | Repository URL |
| `priority` | integer | **MAY** | Resolution priority, 0–100; default 50 (Section 4.3) |
| `tuf` | object | **MUST** for remote | TUF metadata location |
| `tuf.root` | string | **MUST** | URL of the TUF root metadata |
| `tuf.mirrors` | array of string | **MAY** | Mirror URLs |
| `federation` | object | **MAY** | Federation discovery (Section 8) |
| `federation.discovery` | string | **MUST** if `federation` present | URL of the federation discovery document |

### 4.2 `catalog.json`

```json
{
  "schema": "org.veyra.catalog.v1",
  "updated": "2026-12-27T00:00:00Z",
  "applications": [
    {
      "id": "org.example.Editor",
      "name": "Example Editor",
      "summary": "Example text editor",
      "versions": ["1.0.0", "1.1.0"],
      "architectures": ["x86_64", "aarch64"]
    }
  ]
}
```

- `catalog.json` is an index for discovery only.
- A client **MUST NOT** treat catalog data as authoritative for installation;
  installation **MUST** use the signed package and TUF targets metadata.
- `catalog.json` **MUST** be listed in TUF targets metadata with its SHA-256
  digest. A client **MUST** verify the catalog digest against TUF targets before
  using it for search or display.
- The catalog **MUST NOT** be trusted on the basis of an HTTP signature or TLS
  alone; TUF targets is the signature of record.

#### Per-application catalog documents

A repository **MAY** split the catalog into per-application documents for
incremental refresh.

```
veyra/metadata/
├── repository.json
├── catalog.json
└── applications/
    ├── org.example.Editor.json
    └── org.example.Other.json
```

- Each per-application document **MUST** use the schema
  `org.veyra.catalog-entry.v1` and contain the same fields as one entry in
  `catalog.json`'s `applications` array.
- Each per-application document **MUST** be listed in TUF targets metadata with
  its SHA-256 digest.
- `catalog.json` **MUST** list the application IDs and the digest of each
  per-application document.
- A client **MAY** fetch only the per-application documents it needs.
- A per-application document **MUST NOT** contradict `catalog.json`; if they
  disagree, the client **MUST** treat the catalog as inconsistent and report an
  error.
- A repository that provides per-application documents **MUST** also provide
  `catalog.json` for clients that do not support incremental refresh.
- Per-application catalog documents are full documents, not deltas; delta updates
  are not defined in v0.1.

### 4.3 Repository priority

- `priority` is an integer from 0 to 100; higher values are preferred.
- The default priority is 50.
- When multiple repositories provide the same application ID, the client **MUST**
  select the highest-priority repository that has a valid, verified candidate.
- If two or more repositories share the highest priority, the client **MUST**
  report the ambiguity and require the user to choose.
- A user **MAY** override the priority in the local repository configuration; the
  override **MUST** be stored separately from the repository's own metadata.
- Priority **MUST NOT** affect trust: a higher-priority repository is not more
  trusted, and its packages **MUST** still pass TUF and signature verification.

#### Per-application priority

A repository **MAY** declare per-application priority overrides in its
`repository.json`:

```json
{
  "priority": 50,
  "application_priority": {
    "org.example.Editor": 80
  }
}
```

- `application_priority` maps an application ID to an integer 0–100.
- A per-application priority **MUST** override the repository's default priority
  for that application only.
- A per-application priority **MUST NOT** override a user's local priority
  override.
- An application ID in `application_priority` that is not present in the
  repository **MUST** be ignored with a warning.
- Per-application priority **MUST NOT** affect trust.
- Per-application priority is a single integer only; ranges are not defined in
  v0.1.

---

## 5. Trust (TUF)

### 5.1 Roles

| Role | Responsibility |
|---|---|
| Root | Trusted keys and their authority |
| Targets | Distributed targets and their hashes |
| Snapshot | Metadata consistency |
| Timestamp | Freshness |

### 5.2 Requirements

- Every remote repository **MUST** provide TUF metadata.
- The client **MUST** verify TUF metadata before using any target.
- The client **MUST** reject expired, rolled-back, or mismatched metadata.
- Root keys **SHOULD** be kept offline.
- Key rotation and revocation **MUST** be supported.
- Each repository **MUST** have an independent trust configuration.

### 5.3 Signatures

- Ed25519 is the primary signature algorithm.
- A package **MUST** be listed in TUF targets metadata with its SHA-256 digest.
- A package whose digest does not match the TUF targets entry **MUST NOT** be
  installed.
- Unsigned packages **MUST NOT** be installed through normal repository
  operations.

### 5.4 Trust on first use

- Adding a repository **MUST** require the user to confirm the repository's root
  key fingerprint.
- The confirmed root key **MUST** be stored in the repository's trust
  configuration.
- A later change to the root key **MUST** require re-confirmation unless it is a
  valid TUF root rotation.

---

## 6. Repository Operations

### 6.1 Commands

```
veyr repo list
veyr repo add https://example.org/repo
veyr repo remove example
veyr repo refresh
```

### 6.2 `repo add`

- **MUST** fetch `repository.json` and the TUF root metadata.
- **MUST** display the root key fingerprint and require confirmation.
- **MUST** store the repository configuration and trust anchor in the current
  scope.
- **MUST** fail if the repository name already exists in the scope.

### 6.3 `repo remove`

- **MUST** remove the repository configuration and trust anchor.
- **MUST NOT** remove installed applications or Runtimes.
- **SHOULD** warn if installed applications depend on the repository for updates.

### 6.4 `repo refresh`

- **MUST** update TUF metadata and the catalog.
- **MUST** verify TUF metadata before accepting it.
- **MUST NOT** modify installed applications.

---

## 7. Installation from Repositories

1. Resolve the application ID against configured repositories.
2. Verify TUF metadata for the selected repository.
3. Fetch the package descriptor and verify its digest against TUF targets.
4. Verify the package signature (`package-format.md`, Section 8).
5. Verify the package checksums.
6. Install atomically (`package-format.md`, Section 10).

If multiple repositories provide the same application ID, the client **MUST**
apply the priority rules in Section 4.3: select the highest-priority verified
candidate, or require the user to choose when priorities tie.

### 7.1 Differential updates

A repository **MAY** publish a per-package file manifest so that clients can
install or update a package by fetching only content objects they do not
already have.

- The file manifest **MUST** be published as the TUF target
  `files/<id>/<version>.json` and **MUST** be covered by targets metadata.
- The file manifest schema identifier is `org.veyra.package-files.v1`.
- The file manifest **MUST** list every file path with its SHA-256 digest, mode,
  and size, and **MUST** include the application manifest, the package kind,
  the architectures, and the SHA-256 of the full package file.
- Each file's content **MUST** be stored as a content-addressed blob under
  `blobs/sha256/<digest>`.
- A client **MUST** verify the file manifest against TUF targets before using
  it, and **MUST** verify each fetched blob against its SHA-256 digest.
- A client **MUST** check the revocation list against the package SHA-256
  recorded in the file manifest before installing.
- A client **MUST** reuse content objects already present in its local content
  store and **MUST NOT** fetch them again.
- A client **MUST** verify the resulting deployment (`files.json` and
  materialized files) after installation.
- When a repository does not publish a file manifest for a package version, the
  client **MUST** fall back to installing the full package.
- The package signature remains the authority for package authenticity; the
  file manifest is an optimization and **MUST NOT** be used to bypass package
  signature verification when the full package is fetched.

---

## 8. Federation

- Repositories **MAY** reference other repositories through a federation
  descriptor.
- A federated repository **MUST NOT** be trusted implicitly; its trust anchor
  **MUST** be configured independently.
- Federation **MUST NOT** create a mandatory central index.

### 8.1 Discovery document

A repository that participates in federation **MUST** publish a discovery
document at the URL declared in `repository.json`'s `federation.discovery`.

If `federation.discovery` is omitted, the client **MUST** look for the document
at the well-known location `/.well-known/veyra-federation.json` relative to the
repository URL. The well-known location is the default and **MUST** remain
supported; an explicit `federation.discovery` URL **MAY** override it.

```json
{
  "schema": "org.veyra.federation.v1",
  "name": "example-federation",
  "updated": "2026-12-27T00:00:00Z",
  "members": [
    {
      "name": "example",
      "url": "https://example.org/repo",
      "tuf_root": "https://example.org/tuf/root.json",
      "priority": 50
    }
  ]
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.federation.v1` |
| `name` | string | **MUST** | Federation name |
| `updated` | string | **SHOULD** | RFC 3339 timestamp |
| `members` | array of object | **MUST** | Member repositories |
| `members[].name` | string | **MUST** | Member repository name |
| `members[].url` | string | **MUST** | Member repository URL |
| `members[].tuf_root` | string | **MUST** | Member TUF root URL |
| `members[].priority` | integer | **MAY** | Suggested priority (0–100) |

Rules:

- The discovery document **MUST** be covered by the publishing repository's TUF
  targets metadata.
- A member listed in a discovery document **MUST NOT** be added to the client's
  configuration automatically. The user **MUST** explicitly add it, and the
  member's root key **MUST** be confirmed per Section 5.4.
- A member's `priority` is a suggestion only; it **MUST NOT** override a user's
  local priority override.
- A client **MUST NOT** follow federation links recursively without user action.

---

## 9. Conformance

An implementation conforms to this specification if it:

1. Uses OCI Distribution for remote repositories and OCI Image Layout for local
   repositories.
2. Verifies TUF metadata before using any target.
3. Requires confirmation of a repository's root key on first use.
4. Rejects expired, rolled-back, or mismatched metadata.
5. Never installs an unsigned package through normal repository operations.
6. Keeps trust configuration independent per repository.

---

## 10. Decisions

- The well-known federation discovery location is the default and remains
  supported; an explicit `federation.discovery` URL may override it.
- Per-application priority is a single integer, not a range.
- Per-application catalog documents are full documents; delta updates are not
  defined in v0.1.
- Differential updates use a per-package file manifest (`files/<id>/<version>.json`,
  schema `org.veyra.package-files.v1`) with content-addressed file blobs; clients
  fetch only missing content objects and fall back to the full package when no
  file manifest is published.
