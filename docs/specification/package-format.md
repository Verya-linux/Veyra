# Veyra Package Format Specification (VAPP)

**Version:** 0.1
**Status:** Proposed
**Date:** 2026-12-27
**License:** Apache-2.0

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Scope

This specification defines the VAPP container format, the two distribution forms
(`.vapp` and `.vapply`), the internal directory structure, layer encoding, checksum
and signature rules, and the conversion rules between forms.

It does not define the application manifest schema (see `manifest.md`), the Runtime
schema (see `runtime.md`), or repository distribution (see `repository.md`).

---

## 2. Terminology

| Term | Definition |
|---|---|
| **Package** | A VAPP container in either distribution form |
| **Portable Package** | A package with extension `.vapp` and package kind `portable` |
| **Installable Package** | A package with extension `.vapply` and package kind `installable` |
| **Layer** | A compressed TAR archive containing a subtree of the application's files |
| **Payload** | The set of layers and metadata that constitute the application content |
| **Deployment** | An installed, immutable instance of a package version |
| **Content object** | A file stored under its SHA-256 digest in the content store |

---

## 3. Container Format

### 3.1 Encoding

A VAPP package is a single file containing a TAR archive compressed with Zstandard.

- The TAR archive **MUST** use the POSIX.1-2001 (PAX) format.
- The Zstandard stream **MUST** be a valid frame per RFC 8878.
- A package **MUST NOT** rely on TAR extension headers that are not defined by PAX.
- The file extension **MUST** be `.vapp` for Portable Packages and `.vapply` for
  Installable Packages.

### 3.2 Determinism

A package **SHOULD** be reproducible: building the same inputs twice **SHOULD**
produce byte-identical output. To support this:

- Entries **SHOULD** be sorted by path in byte order.
- Timestamps **SHOULD** be normalized to a fixed value.
- Ownership fields **SHOULD** be normalized to `0:0`.
- The Zstandard compression level **SHOULD** be recorded in the build metadata.

Determinism is a **SHOULD**, not a **MUST**, because toolchain differences may
prevent byte-identical output.

### 3.3 Directory structure

```
<name>.vapp | <name>.vapply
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

| Path | Required | Purpose |
|---|---|---|
| `vapp.json` | **MUST** | Container descriptor: format version, package kind, identity, layer index |
| `signatures/package.sig` | **MUST** for distribution | Detached signature over the signed content |
| `metadata/appstream.xml` | **SHOULD** | AppStream metadata for software catalogs |
| `metadata/permissions.json` | **MUST** | Declared permissions and their requested states |
| `manifests/application.json` | **MUST** | Application manifest (`manifest.md`) |
| `manifests/runtime.json` | **MUST** | Runtime requirement or bundled Runtime descriptor (`runtime.md`) |
| `layers/*.tar.zst` | **MUST** (at least one) | Application content layers |
| `checksums/sha256.json` | **MUST** | Digests of all files in the package except itself and signatures |

Unknown top-level entries **MUST** be ignored by readers unless they conflict with a
defined path. Readers **MUST NOT** execute or extract unknown entries.

---

## 4. Container Descriptor (`vapp.json`)

`vapp.json` is the entry point of the package. It **MUST** be the first regular file
in the TAR archive so that a reader can inspect a package without decompressing the
whole stream.

### 4.1 Schema

```json
{
  "schema": "org.veyra.package.v1",
  "kind": "portable",
  "id": "org.example.Editor",
  "version": "1.0.0",
  "architecture": ["x86_64", "aarch64"],
  "created": "2026-12-27T00:00:00Z",
  "build": {
    "builder": "veyra-build 0.1.0",
    "built_at": "2026-12-27T00:00:00Z",
    "source": "https://example.org/editor.git",
    "revision": "0123456789abcdef",
    "zstd_level": 19,
    "reproducible": true
  },
  "layers": [
    {
      "name": "application",
      "path": "layers/application.tar.zst",
      "media_type": "application/vnd.veyra.layer.tar+zstd",
      "sha256": "…",
      "size": 1234567
    },
    {
      "name": "resources",
      "path": "layers/resources.tar.zst",
      "media_type": "application/vnd.veyra.layer.tar+zstd",
      "sha256": "…",
      "size": 234567
    }
  ]
}
```

### 4.2 Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.package.v1` |
| `kind` | string | **MUST** | `portable` or `installable` |
| `id` | string | **MUST** | Application ID, reverse-DNS; **MUST** match `manifests/application.json` |
| `version` | string | **MUST** | Semantic Version; **MUST** match `manifests/application.json` |
| `architecture` | array of string | **MUST** | Architecture identifiers; **MUST** match the application manifest |
| `created` | string | **SHOULD** | RFC 3339 timestamp |
| `build` | object | **MAY** | Reproducibility metadata (Section 4.4) |
| `validity` | object | **MAY** | Optional signature validity window (Section 8.4) |
| `validity.not_before` | string | **MUST** if `validity` present | RFC 3339 timestamp |
| `validity.not_after` | string | **MUST** if `validity` present | RFC 3339 timestamp, later than `not_before` |
| `layers` | array of object | **MUST** | Layer index; at least one entry |
| `layers[].name` | string | **MUST** | Layer name, unique within the package |
| `layers[].path` | string | **MUST** | Path relative to the package root |
| `layers[].media_type` | string | **MUST** | `application/vnd.veyra.layer.tar+zstd` |
| `layers[].sha256` | string | **MUST** | Lowercase hex SHA-256 of the compressed layer file |
| `layers[].size` | integer | **MUST** | Size in bytes of the compressed layer file |

### 4.3 Package kind

| `kind` | Extension | Meaning |
|---|---|---|
| `portable` | `.vapp` | Directly runnable; no installation required |
| `installable` | `.vapply` | Installable under Veyra management |

A reader **MUST** reject a package whose `kind` does not match its file extension.

### 4.4 Build metadata

The optional `build` object records how the package was produced. It is
informational and **MUST NOT** affect verification.

| Field | Type | Required | Description |
|---|---|---|---|
| `builder` | string | **SHOULD** | Builder name and version |
| `built_at` | string | **SHOULD** | RFC 3339 build timestamp |
| `source` | string | **MAY** | Source repository URL |
| `revision` | string | **MAY** | Source revision identifier |
| `zstd_level` | integer | **MAY** | Zstandard compression level |
| `reproducible` | boolean | **MAY** | Whether the builder claims byte-identical reproducibility |
| `attestation` | string | **MAY** | Path to a build attestation file in the package |

- A reader **MUST** ignore unknown fields in `build`.
- `build` **MUST NOT** be used to make trust or compatibility decisions.
- `build` **MUST** be covered by `checksums/sha256.json` and the signature
  statement like any other `vapp.json` content.

#### Build attestation

A package **MAY** include a build attestation at the path named by
`build.attestation`. The attestation **MUST** be listed in
`checksums/sha256.json`.

```json
{
  "schema": "org.veyra.build-attestation.v1",
  "subject": {
    "id": "org.example.Editor",
    "version": "1.0.0",
    "vapp_sha256": "…"
  },
  "builder": "veyra-build 0.1.0",
  "source": "https://example.org/editor.git",
  "revision": "0123456789abcdef",
  "materials": [
    { "uri": "https://example.org/sdk.tar.zst", "sha256": "…" }
  ],
  "signature": {
    "algorithm": "ed25519",
    "key_id": "…",
    "signature": "…"
  }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.build-attestation.v1` |
| `subject` | object | **MUST** | The package the attestation describes |
| `subject.vapp_sha256` | string | **MUST** | SHA-256 of `vapp.json` |
| `builder` | string | **MUST** | Builder identity |
| `source` | string | **MAY** | Source repository URL |
| `revision` | string | **MAY** | Source revision |
| `materials` | array of object | **MAY** | Build inputs with digests |
| `signature` | object | **MUST** | Ed25519 signature over the JCS encoding of the attestation without `signature` |

- A verifier **MAY** verify the attestation signature against a trusted builder
  key.
- Attestation verification is **informational** in v0.1: a missing or
  unverifiable attestation **MUST NOT** by itself fail installation.
- A verifier **MUST** reject an attestation whose `subject.vapp_sha256` does not
  match the package.
- The attestation **MUST NOT** be used to override any other verification step.
- Build attestations are **OPTIONAL** for all packages in v0.1. A repository
  **MAY** require them as a condition for accepting a package; that requirement
  is repository policy, not a package format requirement.

---

## 5. Package Types

Package type describes how the Runtime is provided. It is declared in
`manifests/runtime.json` and is independent of `kind`.

| Type | Runtime source | Typical use |
|---|---|---|
| `standard` | References a Shared Runtime | Normal applications |
| `portable` | Bundles its Runtime | Removable media, offline use |
| `hybrid` | Bundles some components, references others | Special dependency needs |

- A `standard` package **MUST** declare a Runtime reference and **MUST NOT** contain
  Runtime layers.
- A `portable` package **MUST** contain all Runtime layers it needs and **MUST NOT**
  require an external Runtime at execution time.
- A `hybrid` package **MUST** declare which Runtime components are bundled and which
  are referenced.

Bundling a Runtime does not imply a particular execution mode. A `portable` package
type **MAY** run in Sandbox mode.

---

## 6. Layers

### 6.1 Layer encoding

- Each layer is a TAR archive compressed with Zstandard.
- Layer paths are relative to the application root and **MUST NOT** contain `..`
  components or absolute paths.
- Layers are applied in the order listed in `vapp.json`.
- A later layer **MAY** replace a file from an earlier layer; the replacement is
  recorded in the deployment's file index.

### 6.2 Layer names

| Name | Content |
|---|---|
| `application` | Executables, libraries, and application code |
| `resources` | Icons, translations, documentation, and other static data |
| `runtime` | Bundled Runtime content (Portable and Hybrid packages only) |

Additional layer names **MAY** be defined. Names are unique within a package.

### 6.3 File metadata

- Executable files **MUST** carry the executable permission bit in the TAR header.
- Setuid and setgid bits **MUST NOT** be present; a reader **MUST** reject a layer
  containing them.
- Device nodes, FIFOs, and sockets **MUST NOT** be present in a layer.
- Symbolic links **MAY** be present; a link target **MUST NOT** escape the
  application root.

### 6.4 Deduplication

Deduplication operates at two different units:

| Unit | Scope | Rule |
|---|---|---|
| **Layer** | Transfer | A layer is transferred and verified as a single compressed object |
| **File** | Storage | Each regular file's content is stored once, keyed by its SHA-256 digest |

- The content store **MUST** store each distinct file content once, regardless of
  how many layers, packages, versions, or applications contain it.
- Identical file content in two layers or two package versions **MUST** resolve to
  the same content object.
- The deployment file index (`files.json`, Section 10) **MUST** map each installed
  path to its content object digest.
- Symbolic links **MUST** be recorded as link metadata in `files.json`; they are
  not content objects.
- An empty file has the well-known SHA-256 digest
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` and **MUST**
  be stored as a single shared object.
- Layer-level deduplication **MAY** additionally be used for transfer, but it
  **MUST NOT** replace file-level storage deduplication.

---

## 7. Checksums

### 7.1 `checksums/sha256.json`

```json
{
  "schema": "org.veyra.checksums.v1",
  "algorithm": "sha256",
  "files": {
    "vapp.json": "…",
    "metadata/appstream.xml": "…",
    "metadata/permissions.json": "…",
    "manifests/application.json": "…",
    "manifests/runtime.json": "…",
    "layers/application.tar.zst": "…",
    "layers/resources.tar.zst": "…"
  }
}
```

- `files` **MUST** list every regular file in the package except
  `checksums/sha256.json` and files under `signatures/`.
- Digests **MUST** be lowercase hexadecimal SHA-256.
- A reader **MUST** verify every listed digest before using the file.
- A file present in the package but absent from `files` **MUST** cause verification
  to fail, except for the excluded paths above.

### 7.2 Verification order

A conforming reader **MUST** perform verification in this order:

1. Parse `vapp.json` and check `schema`, `kind`, and extension consistency.
2. Verify `checksums/sha256.json` against every listed file.
3. Verify that no unlisted file exists.
4. Verify the signature over the signed content (Section 8).
5. Verify each layer's `sha256` and `size` against `vapp.json`.
6. Verify that `vapp.json` identity fields match `manifests/application.json`.

A package that fails any step **MUST NOT** be installed or executed.

---

## 8. Signatures

### 8.1 Signed content

The signature covers a **signature statement**: a JSON object describing exactly
what is being signed.

```json
{
  "schema": "org.veyra.signature-statement.v1",
  "package": {
    "id": "org.example.Editor",
    "version": "1.0.0",
    "kind": "portable",
    "architecture": ["x86_64", "aarch64"]
  },
  "vapp_sha256": "…",
  "checksums_sha256": "…",
  "files": {
    "metadata/appstream.xml": "…",
    "metadata/permissions.json": "…",
    "manifests/application.json": "…",
    "manifests/runtime.json": "…",
    "layers/application.tar.zst": "…",
    "layers/resources.tar.zst": "…"
  }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.signature-statement.v1` |
| `package` | object | **MUST** | Identity copied from `vapp.json` |
| `package.id` | string | **MUST** | Application ID |
| `package.version` | string | **MUST** | Application version |
| `package.kind` | string | **MUST** | `portable` or `installable` |
| `package.architecture` | array of string | **MUST** | Architecture identifiers |
| `vapp_sha256` | string | **MUST** | SHA-256 of the `vapp.json` bytes |
| `checksums_sha256` | string | **MUST** | SHA-256 of the `checksums/sha256.json` bytes |
| `files` | object | **MUST** | The `files` map from `checksums/sha256.json` |

The signed bytes are the **RFC 8785 JSON Canonicalization Scheme (JCS)** encoding
of the signature statement, UTF-8 encoded.

- The statement **MUST** be canonicalized with RFC 8785 before signing and before
  verification.
- A verifier **MUST** reconstruct the statement from the package and compare the
  canonical bytes; it **MUST NOT** trust a statement supplied alongside the
  signature.
- `files` **MUST** contain exactly the entries of `checksums/sha256.json`'s `files`
  map.
- `package` **MUST** match the corresponding fields in `vapp.json`.
- Because JCS sorts object keys and escapes strings per RFC 8785, path names
  containing `:`, newlines, or non-ASCII characters are unambiguous.
- Adding a field to the statement requires a new `schema` identifier.

### 8.2 Signature file

`signatures/package.sig` is a JSON document:

```json
{
  "schema": "org.veyra.signature.v1",
  "algorithm": "ed25519",
  "key_id": "…",
  "signature": "…",
  "signed_at": "2026-12-27T00:00:00Z"
}
```

| Field | Required | Description |
|---|---|---|
| `schema` | **MUST** | `org.veyra.signature.v1` |
| `algorithm` | **MUST** | `ed25519` in v0.1 |
| `key_id` | **MUST** | Identifier of the signing key |
| `signature` | **MUST** | Base64-encoded Ed25519 signature over the signed content |
| `signed_at` | **SHOULD** | RFC 3339 timestamp |

### 8.3 Trust

- A package **MUST NOT** be installed from a repository unless its signature
  verifies against a key trusted by that repository's TUF metadata.
- A standalone package **MAY** be run without a trusted key only after an explicit
  user confirmation that displays the signing key fingerprint and the fact that the
  publisher is unverified.
- Multiple signatures **MAY** be present as `signatures/<key_id>.sig`. A reader
  **MUST** accept the package if at least one signature verifies against a trusted
  key.

### 8.4 Validity and revocation

- `vapp.json` **MAY** include a `validity` object with `not_before` and `not_after`
  timestamps. Because `vapp.json` is covered by `vapp_sha256` in the signature
  statement, the validity window is authenticated by the signature.
- If `validity` is present, a verifier **MUST** reject the signature when the
  current time is outside the window.
- If `validity` is absent, the signature has no time limit; freshness is then
  enforced by TUF metadata for repository packages.
- Revocation is **not** embedded in the package. Revocation is expressed in TUF
  metadata: a revoked package digest **MUST** be removed from TUF targets, and a
  revoked signing key **MUST** be removed from TUF root/targets.
- A verifier **MUST** reject a package whose digest appears in a repository's
  revocation list, even if the signature itself is valid.
- A standalone package with an expired `validity` window **MAY** be run only after
  an explicit user confirmation that states the signature has expired.

#### Revocation list

A repository **MAY** publish a dedicated signed revocation list in addition to
TUF targets. The list is a TUF target named `revocations.json`:

```json
{
  "schema": "org.veyra.revocations.v1",
  "updated": "2026-12-27T00:00:00Z",
  "revoked_packages": [
    { "id": "org.example.Editor", "version": "1.0.0", "sha256": "…", "reason": "compromised" }
  ],
  "revoked_keys": [
    { "key_id": "…", "reason": "compromised" }
  ]
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.revocations.v1` |
| `updated` | string | **MUST** | RFC 3339 timestamp |
| `revoked_packages` | array of object | **MUST** | Revoked package digests |
| `revoked_packages[].sha256` | string | **MUST** | SHA-256 of the revoked package file |
| `revoked_packages[].reason` | string | **SHOULD** | `compromised`, `superseded`, or `withdrawn` |
| `revoked_packages[].not_before` | string | **MAY** | RFC 3339 time from which the revocation is enforced |
| `revoked_keys` | array of object | **MAY** | Revoked signing keys |
| `revoked_keys[].key_id` | string | **MUST** | Revoked key identifier |
| `revoked_keys[].reason` | string | **SHOULD** | `compromised` or `retired` |
| `revoked_keys[].not_before` | string | **MAY** | RFC 3339 time from which the revocation is enforced |

- The revocation list **MUST** be listed in TUF targets metadata with its SHA-256
  digest; TUF targets is the signature of record.
- A verifier **MUST** check the revocation list before installing or running a
  package from that repository.
- A revoked package digest **MUST** be rejected even if its signature is valid.
- A revoked key **MUST NOT** be accepted for new signatures; packages already
  installed and signed by that key **SHOULD** be reported to the user.
- A revocation list **MUST NOT** be used to revoke packages from another
  repository.
- A revocation entry with `not_before` in the future is **staged**: the verifier
  **MUST NOT** enforce it before that time, and **MUST** enforce it at or after
  that time.
- A staged revocation **MUST** be displayed to the user as "revocation scheduled"
  when the affected package is used before `not_before`.

---

## 9. Distribution Forms

### 9.1 `.vapp` — Portable Package

- **MUST** have `kind: "portable"`.
- **MUST** be runnable directly: `veyr run ./editor.vapp`.
- **MAY** be run without installation.
- **MAY** store application data in a portable data directory adjacent to the
  package or on the removable medium, when the user enables portable data mode.
- **MUST NOT** require a Shared Runtime when its package type is `portable`.

### 9.2 `.vapply` — Installable Package

- **MUST** have `kind: "installable"`.
- **MUST** be installable: `veyr install ./editor.vapply`.
- **MUST** support update, rollback, and removal under Veyra management.
- **SHOULD** declare desktop integration metadata (desktop entry, icons, MIME types)
  in `metadata/appstream.xml` and the application manifest.
- **MAY** reference a Shared Runtime (package type `standard`).

### 9.3 Conversion

Conversion between forms changes only the container descriptor and the extension;
the payload **MUST NOT** be rebuilt.

- `veyr convert editor.vapp --to installable` produces `editor.vapply` with
  `kind: "installable"`.
- `veyr convert editor.vapply --to portable` produces `editor.vapp` with
  `kind: "portable"`.
- Conversion **MUST** preserve all layers, manifests, metadata, and checksums.
- Conversion **MUST** re-sign the package or mark it unsigned; it **MUST NOT** copy a
  signature that no longer matches the modified `vapp.json`.
- A package whose package type is `standard` **MAY** be converted to `portable`
  only if Runtime layers are added; otherwise conversion **MUST** fail with a
  diagnostic.

---

## 10. Installation Layout

When an Installable Package is installed, its content is stored in the content store
and referenced by an immutable deployment:

```
<scope>/applications/<id>/
├── current -> deployments/<version>
└── deployments/
    └── <version>/
        ├── manifest.json
        ├── files.json
        └── root/
```

- `root/` contains the extracted application content.
- `files.json` maps each installed path to its content object digest (Section 6.4).
- `current` is a reference switched atomically after verification succeeds.
- A failed installation **MUST NOT** modify `current`.

### 10.1 `files.json`

```json
{
  "schema": "org.veyra.files.v1",
  "files": {
    "bin/editor": { "sha256": "…", "mode": "0755", "size": 123456 },
    "share/editor/icon.png": { "sha256": "…", "mode": "0644", "size": 4096 }
  },
  "symlinks": {
    "bin/editor-link": "editor"
  }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.files.v1` |
| `files` | object | **MUST** | Map of installed path to content object metadata |
| `files[].sha256` | string | **MUST** | Digest of the content object |
| `files[].mode` | string | **MUST** | Octal permission bits, e.g. `0755` |
| `files[].size` | integer | **MUST** | Size in bytes |
| `symlinks` | object | **MAY** | Map of link path to link target |

- Every regular file in `root/` **MUST** have an entry in `files`.
- Every entry in `files` **MUST** resolve to an existing content object.
- Two paths with identical content **MUST** share the same `sha256`.

---

## 11. Error Handling

A reader **MUST** report a specific error for each failure class:

| Condition | Error class |
|---|---|
| Not a valid Zstandard stream | `InvalidCompression` |
| Not a valid PAX TAR archive | `InvalidArchive` |
| Missing required entry | `MissingEntry` |
| Unknown or unsupported `schema` | `UnsupportedSchema` |
| `kind` does not match extension | `KindMismatch` |
| Digest mismatch | `ChecksumMismatch` |
| Unlisted file present | `UnexpectedFile` |
| Signature invalid or untrusted | `SignatureInvalid` |
| Path traversal or forbidden file type | `UnsafeEntry` |

A reader **MUST NOT** partially apply a package after an error.

---

## 12. Conformance

An implementation conforms to this specification if it:

1. Reads and validates every required entry in Section 3.3.
2. Enforces the verification order in Section 7.2.
3. Rejects packages that fail any **MUST** requirement.
4. Preserves payload bytes during `.vapp` ↔ `.vapply` conversion.
5. Reports the error classes in Section 11.

---

## 13. Decisions

- Build attestations are optional in v0.1; a repository may require them by
  policy.
- Revocation lists support staged revocation through `not_before`.
- `vapp.json` supports an optional `build` object; it is informational and never
  affects verification.
