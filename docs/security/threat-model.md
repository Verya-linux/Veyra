# Veyra Threat Model

**Version:** 0.1
**Status:** Proposed
**Date:** 2026-12-27
**License:** Apache-2.0

---

## 1. Scope

This document describes the assets Veyra protects, the adversaries it considers,
the trust boundaries it assumes, and the mitigations it applies. It is the
reference for security requirements in the specification set.

---

## 2. Assets

| Asset | Description |
|---|---|
| User data | Files, credentials, and application data on the host |
| Host integrity | The operating system, kernel, and user session |
| Application integrity | The bytes of an installed application and its Runtime |
| Repository integrity | Metadata and packages served by a repository |
| Trust anchors | TUF root keys and repository trust configuration |
| Permission state | The user's recorded permission decisions |
| Update history | Deployments and rollback targets |

---

## 3. Adversaries

| Adversary | Capability |
|---|---|
| Malicious application author | Controls application content and manifest |
| Malicious repository operator | Controls repository metadata and packages |
| Compromised distribution server | Can serve modified content |
| Network attacker | Can observe, block, or modify traffic |
| Local attacker | Has access to the user's filesystem or session |
| Malicious Runtime | Controls Runtime content |
| Supply-chain attacker | Can influence a dependency or build input |

---

## 4. Trust Boundaries

```
┌──────────────────────────────────────────────────────────┐
│ Host kernel and user session (trusted)                   │
│  ┌────────────────────────────────────────────────────┐  │
│  │ Veyra CLI / core (trusted, unprivileged)           │  │
│  │  ┌──────────────────────────────────────────────┐  │  │
│  │  │ Sandboxed application (untrusted)            │  │  │
│  │  └──────────────────────────────────────────────┘  │  │
│  └────────────────────────────────────────────────────┘  │
│  ┌────────────────────────────────────────────────────┐  │
│  │ veyra-helper (trusted, minimal privileged API)     │  │
│  └────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
         ▲                                    ▲
         │ TUF + signatures                   │ OCI Distribution
┌────────┴────────┐                  ┌────────┴────────┐
│ Repository      │                  │ Direct source   │
│ (untrusted)     │                  │ (untrusted)     │
└─────────────────┘                  └─────────────────┘
```

- The host kernel and the user's session are trusted.
- The Veyra CLI and core are trusted but run unprivileged.
- Applications, repositories, direct sources, and Runtime content are untrusted.
- The privileged helper is trusted but exposes only a minimal, fixed API.

---

## 5. Threats and Mitigations

| ID | Threat | Mitigation | Specification |
|---|---|---|---|
| T1 | Tampered application package | SHA-256 checksums + Ed25519 signature | `package-format.md` |
| T2 | Malicious repository | TUF metadata verification | `repository.md` |
| T3 | Compromised distribution server | TUF + offline root keys | `repository.md` |
| T4 | Malicious application accessing host | Sandbox, permissions, Landlock, Seccomp | `execution.md`, `permissions.md` |
| T5 | Privilege escalation | Minimal helper API, no setuid in packages | `package-format.md`, `architecture.md` |
| T6 | Failed or interrupted update | Atomic deployment, reference switch | `package-format.md` |
| T7 | Replay of old signed metadata | TUF version and expiration checks | `repository.md` |
| T8 | Dependency confusion | Content-addressed storage, pinned Runtime dependencies | `runtime.md` |
| T9 | Malicious Runtime | Runtime signature and TUF verification | `runtime.md`, `repository.md` |
| T10 | Path traversal in layers | Reject `..`, absolute paths, escaping symlinks | `package-format.md` |
| T11 | Silent loss of sandboxing | Host capability inspection and security-level reporting | `execution.md` |
| T12 | Permission creep | Default deny, explicit states, human-readable review | `permissions.md` |

---

## 6. Security Requirements

These requirements are normative for all implementations.

1. A package that fails signature verification **MUST NOT** be installed.
2. Unknown permissions **MUST NOT** be granted implicitly.
3. Runtime dependencies **MUST** be pinned in deployments.
4. Application data and executable content **MUST** be separated.
5. The privileged helper's API **MUST** be minimal and fixed.
6. If the sandbox cannot be used, the user **MUST** be told explicitly.
7. TUF metadata that is expired, rolled back, or inconsistent **MUST** be rejected.
8. A package containing setuid/setgid files, device nodes, or escaping paths
   **MUST** be rejected.
9. An unavailable security mechanism **MUST NOT** be silently ignored.
10. A repository's root key **MUST** be confirmed by the user on first use.

---

## 7. Assumptions and Limitations

- The host kernel is not compromised.
- The user's session and home directory are not compromised by another local
  attacker.
- Hardware side channels are out of scope.
- The security of a repository depends on the protection of its signing keys.
- Sandbox strength depends on host kernel features; Veyra reports the effective
  level rather than assuming full isolation.
- Portable mode without isolation provides no protection against a malicious
  application; the user is warned explicitly.

---

## 8. Out of Scope

- Kernel vulnerabilities and exploits.
- Physical attacks.
- Denial-of-service against repositories.
- Legal or licensing compliance of distributed applications.
- Security of applications after they are granted permissions.

---

## 9. Review

This threat model **SHOULD** be reviewed whenever:

- A new execution mode or permission category is added.
- A new repository type or trust mechanism is introduced.
- A new privileged operation is added to the helper API.
