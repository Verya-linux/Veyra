# Veyra Permissions Specification

**Version:** 0.1
**Status:** Proposed
**Date:** 2026-12-27
**License:** Apache-2.0

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Scope

This specification defines permission categories, permission states, the permission
declaration format, permission profiles, presentation rules, and enforcement
requirements.

Enforcement mechanics are defined in `execution.md`.

---

## 2. Permission States

Every permission has exactly one state:

| State | Meaning |
|---|---|
| `allow` | Granted without prompting |
| `deny` | Refused |
| `ask` | Prompt the user when the application requests it |

- The default state for any permission not declared by the application is `deny`.
- The default state for a declared permission that the user has not decided is
  `ask`, unless the application declares `deny`.
- An unknown permission name **MUST NOT** be granted implicitly.

---

## 3. Permission Categories

| Category | Permissions |
|---|---|
| Network | `internet`, `local_network` |
| Filesystem | `read`, `write`, `execute` on declared paths |
| Display | `wayland`, `x11` |
| Audio | `playback`, `recording` |
| Device | `camera`, `usb`, `gpu` |
| IPC | `dbus` (scoped names), `unix_socket` |
| Process | `limited_process` |

### 3.1 Network

| Permission | Description |
|---|---|
| `internet` | Outbound internet access |
| `local_network` | Access to the local network |

### 3.2 Filesystem

Filesystem permissions are expressed as a list of path grants:

```json
{
  "path": "xdg:documents",
  "access": ["read", "write"]
}
```

- `path` **MUST** be either an XDG directory token (`xdg:documents`,
  `xdg:downloads`, `xdg:pictures`, `xdg:music`, `xdg:videos`), an absolute host
  path, or a glob pattern as defined below.
- `access` **MUST** contain one or more of `read`, `write`, `execute`.
- A path grant **MUST NOT** grant access to the entire home directory unless the
  user explicitly approves it.
- File access granted through the file picker **MUST** be scoped to the selected
  file or directory and **MUST NOT** persist beyond the session unless the user
  chooses to remember it.

#### Glob patterns

A path grant **MAY** contain glob patterns. Globs are restricted to a single path
segment unless the pattern ends with `/**`.

| Pattern | Matches |
|---|---|
| `*` | Any sequence of characters within one path segment |
| `?` | Any single character within one path segment |
| `**` | Zero or more path segments; **MUST** appear only as a complete segment |
| `[abc]` | One character from the set |
| `[a-z]` | One character from the range |

Rules:

- A glob **MUST** be absolute or start with an XDG token (`xdg:documents/**`).
- A glob **MUST NOT** contain `..` segments.
- A glob **MUST NOT** match the entire home directory (`~/**` or `/**` is invalid).
- A glob **MUST** be resolved at enforcement time; the sandbox **MUST** apply the
  grant only to paths that exist and match.
- A glob grant **MUST** be displayed to the user as the pattern plus a plain-language
  description of what it covers.
- A glob grant **MUST** be limited to at most **1024 matched paths**. If a glob
  matches more than 1024 paths, resolution **MUST** fail with a diagnostic and
  the grant **MUST NOT** be applied.
- The limit is a fixed constant in v0.1 and **MUST NOT** be configurable by an
  application or repository. An administrator **MAY** raise it through the system
  configuration; a raised limit **MUST** be reported in `veyr info`.

### 3.3 Display

| Permission | Description |
|---|---|
| `wayland` | Connect to the Wayland compositor |
| `x11` | Connect to the X11 server |

### 3.4 Audio

| Permission | Description |
|---|---|
| `playback` | Audio output |
| `recording` | Audio input |

### 3.5 Device

| Permission | Description |
|---|---|
| `camera` | Camera access |
| `usb` | USB device access |
| `gpu` | GPU access |

### 3.6 IPC

| Permission | Description |
|---|---|
| `dbus` | Access to declared D-Bus names |
| `unix_socket` | Access to declared Unix sockets |

### 3.7 Process

| Permission | Description |
|---|---|
| `limited_process` | Limited interaction with other processes |

---

## 4. Declaration Format

The application declares requested permissions in `metadata/permissions.json` and
in the manifest's `permissions` object. The two **MUST** agree.

```json
{
  "schema": "org.veyra.permissions.v1",
  "network": {
    "internet": "ask",
    "local_network": "deny"
  },
  "filesystem": [
    {
      "path": "xdg:documents",
      "access": ["read", "write"],
      "state": "ask"
    }
  ],
  "display": {
    "wayland": "allow",
    "x11": "ask"
  },
  "audio": {
    "playback": "allow",
    "recording": "deny"
  },
  "devices": {
    "camera": "deny",
    "usb": "deny",
    "gpu": "ask"
  },
  "ipc": {
    "dbus": [],
    "unix_socket": []
  },
  "process": {
    "limited_process": "deny"
  }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema` | string | **MUST** | `org.veyra.permissions.v1` |
| `network` | object | **MUST** | Network permission states |
| `filesystem` | array | **MUST** | Filesystem path grants |
| `display` | object | **MUST** | Display permission states |
| `audio` | object | **MAY** | Audio permission states |
| `devices` | object | **MUST** | Device permission states |
| `ipc` | object | **MAY** | IPC permission states |
| `process` | object | **MAY** | Process permission states |

- A declared state **MUST** be `allow`, `deny`, or `ask`.
- An application **MUST NOT** declare `allow` for a permission it does not use.
- A permission declared `allow` by the application is still subject to the user's
  policy; the user **MAY** downgrade it to `deny` or `ask`.

---

## 5. Permission Profiles

A **permission profile** is a named set of permission defaults for a class of
application. Profiles are a starting point for user policy, not a grant.

| Profile | Typical defaults |
|---|---|
| `editor` | Filesystem via picker; no network; no devices |
| `browser` | Internet; downloads; no camera/microphone by default |
| `media-player` | Audio playback; filesystem read via picker |
| `developer-tool` | Filesystem read/write on a project directory; local network optional |

- A profile **MUST NOT** grant a permission that the application did not declare.
- A profile **MUST NOT** override an explicit user decision.
- A profile **MAY** be selected by the user at install time or changed later.

### 5.1 Built-in profiles

Built-in profiles are shipped with Veyra and use unqualified names:
`editor`, `browser`, `media-player`, `developer-tool`.

- A repository **MUST NOT** define or override an unqualified built-in profile
  name.

### 5.2 Repository-provided profiles

Repositories **MAY** provide additional profiles. They are an opt-in extension,
not a trust grant.

- A repository-provided profile name **MUST** be namespaced with the repository
  name: `<repository>.<profile>`, for example `example.editor-lite`.
- A repository-provided profile **MUST** be declared in the repository's signed
  metadata and **MUST** be covered by TUF targets.
- A repository-provided profile **MUST NOT** use an unqualified name or the
  `veyra.` prefix.
- A repository-provided profile **MUST** be validated against the same schema as
  built-in profiles.
- A repository-provided profile **MUST NOT** be applied automatically. The user
  **MUST** explicitly select it, and the full resulting permission set **MUST** be
  displayed before it takes effect.
- Removing a repository **MUST NOT** change permissions already applied from its
  profiles; the applied permission set remains as recorded.
- A repository-provided profile **MUST NOT** grant a permission the application
  did not declare, and **MUST NOT** override an explicit user decision.

### 5.3 Profile composition

A profile **MAY** reference other profiles to compose a permission set.

```json
{
  "name": "example.editor-lite",
  "extends": ["editor"],
  "permissions": {
    "network": { "internet": "deny", "local_network": "deny" }
  }
}
```

- `extends` **MUST** be an array of profile names.
- A profile **MUST NOT** extend itself, directly or indirectly. Cycles **MUST** be
  rejected.
- A repository-provided profile **MAY** extend a built-in profile and other
  profiles from the same repository. It **MUST NOT** extend a profile from another
  repository unless that repository is also configured.
- When profiles conflict, the extending profile's explicit value wins; otherwise
  the first profile in `extends` order wins.
- A composed profile **MUST NOT** grant a permission the application did not
  declare.
- The fully resolved permission set **MUST** be displayed to the user before the
  profile is applied.

#### Removing inherited permissions

A profile **MAY** remove a permission inherited from a parent profile by setting
it to `deny` explicitly.

```json
{
  "name": "example.editor-lite",
  "extends": ["editor"],
  "permissions": {
    "network": { "internet": "deny", "local_network": "deny" }
  }
}
```

- An explicit `deny` in the extending profile **MUST** override an inherited
  `allow` or `ask`.
- A profile **MUST NOT** remove a permission by omitting it; omission means
  "inherit".
- A profile **MUST NOT** remove a permission that the application declares as
  required for its core function; such a profile **MUST** be rejected at
  validation time.
- A removed permission **MUST** be shown to the user as "Denied by profile".

#### Required permissions

A profile **MAY** mark a permission as `required` to prevent it from being
removed by an extending profile.

```json
{
  "name": "example.browser-lite",
  "extends": ["browser"],
  "required": ["network.internet"]
}
```

- `required` **MUST** be an array of permission identifiers.
- A permission listed in `required` **MUST NOT** be set to `deny` by an extending
  profile; such a profile **MUST** be rejected at validation time.
- A profile **MUST NOT** mark a permission as `required` that the application did
  not declare.
- A `required` permission **MUST** still be subject to the user's explicit
  decision; `required` constrains profiles, not the user.

---

## 6. Presentation

Permissions **MUST** be presented in human-readable terms, not as raw identifiers.

| Technical | User-facing |
|---|---|
| `filesystem=home` | "Read and write your Home folder" |
| `network=internet` | "Connect to the internet" |
| `device=camera` | "Use the camera" |
| `audio=recording` | "Use the microphone" |
| `display=wayland` | "Show windows on your desktop" |

- The presentation **MUST** state the current state (`Allowed`, `Denied`, `Ask`).
- The presentation **MUST** be available before installation and after
  installation.
- Changing a permission **MUST** take effect for subsequent launches.
- Revoking a permission **MUST** also affect running processes where the mechanism
  permits:
  - **Network**: the sandbox network namespace is torn down; the process loses
    network access immediately.
  - **Filesystem**: the mount is removed where the kernel permits; otherwise the
    change applies at the next launch and the user is told.
  - **Device**: the device node is removed from the sandbox view.
  - **Display / Audio / IPC**: the connection is closed where the mechanism
    permits; otherwise the change applies at the next launch.
- When a live change cannot be applied, Veyra **MUST** report that the change
  takes effect at the next launch and **MUST NOT** claim it is already enforced.

### 6.1 Live permission changes

Live permission changes are performed through a new `veyr` invocation; there is
no resident daemon and no control socket in v0.1.

```
veyr permission set org.example.Editor network.internet deny
veyr permission list org.example.Editor
```

- A live change **MUST** be applied by the `veyr` process to the running
  application's sandbox using the mechanisms in `execution.md`.
- The `veyr` process **MUST** locate the running application through a per-user
  runtime state directory; it **MUST NOT** require a daemon.
- If the application is not running, the change **MUST** be recorded and applied
  at the next launch.
- A live change **MUST** be recorded in the permission state before it is
  applied, so that a crash does not lose the user's decision.
- A live change **MUST NOT** be applied to an application running in a different
  user scope.
- A control socket **MUST NOT** be opened in v0.1; adding one requires a
  specification revision. Live changes are performed only through a new `veyr`
  invocation.

---

## 7. Enforcement

- A permission not granted **MUST** be enforced by the sandbox mechanisms in
  `execution.md`.
- If a permission cannot be enforced because a mechanism is unavailable, the
  application **MUST NOT** be run with that permission silently granted; the user
  **MUST** be informed.
- Permission decisions **MUST** be recorded per application and per scope (user or
  system).
- Permission state **MUST** be inspectable with `veyr info`.

---

## 8. Conformance

An implementation conforms to this specification if it:

1. Treats undeclared permissions as `deny`.
2. Supports `allow`, `deny`, and `ask`.
3. Validates declarations against Section 4.
4. Presents permissions in human-readable form.
5. Enforces granted permissions through the sandbox.
6. Never grants an unknown permission implicitly.
7. Records and exposes permission state per application.

---

## 9. Decisions

- Glob grants are limited to 1024 matched paths; an administrator may raise the
  limit through system configuration.
- Live permission changes use a new `veyr` invocation; no control socket is
  opened in v0.1.
- Profiles may mark permissions as `required` to prevent removal by extending
  profiles.
