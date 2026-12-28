# Veyra Execution Specification

**Version:** 0.1
**Status:** Proposed
**Date:** 2026-12-27
**License:** Apache-2.0

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be
interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Scope

This specification defines the two execution modes (Sandbox and Portable), the
sandbox engine, host integration, security-level reporting, and the execution
lifecycle.

Permission categories and states are defined in `permissions.md`. Runtime
resolution is defined in `runtime.md`.

---

## 2. Execution Modes

Veyra defines two execution modes. Execution mode is independent of package kind
(`.vapp` / `.vapply`) and package type (`standard` / `portable` / `hybrid`).

| | Sandbox | Portable |
|---|---|---|
| Filesystem isolation | Yes | Optional |
| Network restriction | Yes | Optional |
| Device restriction | Yes | Optional |
| Process isolation | Yes | Optional |
| Offline execution | Possible | Possible |
| Default | **Yes** | No |

### 2.1 Sandbox mode

Sandbox mode **MUST**:

- Construct an isolated filesystem view containing only the application, its
  Runtime, and explicitly granted paths.
- Apply the declared permission policy.
- Restrict network access unless granted.
- Restrict device access unless granted.
- Isolate the process namespace.

### 2.2 Portable mode

Portable mode runs the application without the default isolation profile.

- Portable mode **MAY** still enable any subset of isolation (filesystem, network,
  device, process).
- When Portable mode runs without isolation, the CLI **MUST** display a warning
  that names the missing isolation and requires explicit confirmation unless the
  user has set a persistent preference.
- Portable mode **MUST NOT** be described as "unrestricted" in user-facing text;
  it is "unconfined by default".

#### Portable isolation profiles

Portable mode defines named isolation profiles so that partial isolation is
explicit and reproducible.

| Profile | Isolation applied | Derived label |
|---|---|---|
| `none` | None | `S0` |
| `filesystem` | Filesystem and mount isolation | `S1` |
| `network` | Filesystem isolation + network restriction | `S1` |
| `full` | All mechanisms available on the host (same as Sandbox) | highest satisfied |

- The default Portable profile is `none`.
- A profile **MUST** be selected with `veyr run --mode portable --isolate <profile>`.
- A profile **MUST NOT** be reported as stronger than the mechanisms actually
  available on the host.
- The `full` profile **MUST** apply the same mechanism set as Sandbox mode.
- Selecting `none` **MUST** trigger the warning in Section 2.2.

#### Repository-provided isolation profiles

Repositories **MAY** provide additional Portable isolation profiles.

- A repository-provided profile name **MUST** be namespaced:
  `<repository>.<profile>`, for example `example.strict`.
- A repository-provided profile **MUST** be declared in the repository's signed
  metadata and covered by TUF targets.
- A repository-provided profile **MUST NOT** use an unqualified name or the
  `veyra.` prefix.
- A repository-provided profile **MUST** be defined as a subset of the mechanism
  set in Section 3.3; it **MUST NOT** introduce new mechanisms.
- A repository-provided profile **MUST NOT** be applied automatically. The user
  **MUST** explicitly select it, and the resulting mechanism set **MUST** be
  displayed before it takes effect.
- Removing a repository **MUST NOT** change profiles already applied; the applied
  mechanism set remains as recorded.
- A repository-provided profile **MUST NOT** be reported as stronger than the
  mechanisms actually available on the host.
- A repository-provided profile **MUST** declare its mechanism set explicitly; it
  **MUST NOT** reference a built-in profile by name. Built-in profile names are
  reserved for the built-in definitions.

### 2.3 Mode selection

```
veyr run org.example.Editor
veyr run --mode sandbox org.example.Editor
veyr run --mode portable org.example.Editor
```

- The default mode is `sandbox`.
- A requested mode **MUST** be listed in the manifest's `execution.supported`.
- If the requested mode is unsupported, execution **MUST** fail with a diagnostic
  listing the supported modes.

---

## 3. Sandbox Engine

### 3.1 Components

| Technology | Role | Required |
|---|---|---|
| Bubblewrap | Filesystem and namespace construction | **MUST** for sandbox mode |
| Seccomp | System call filtering | **SHOULD** |
| Landlock | File access restriction | **SHOULD** |
| Linux namespaces | Process, network, mount isolation | **MUST** |
| cgroups v2 | Resource control | **MAY** |
| xdg-desktop-portal | Safe host capability access | **SHOULD** |

### 3.2 Host capability inspection

Before execution, Veyra **MUST** inspect the host and determine which mechanisms
are available.

- An unavailable mechanism **MUST NOT** be silently ignored.
- The effective security state **MUST** be reported at execution time.
- If a mechanism required for the requested mode is unavailable, execution
  **MUST** fail unless the user explicitly accepts a reduced security state.

### 3.3 Security state

The authoritative representation of sandbox strength is a **per-mechanism set**.
Each mechanism is reported as `available` or `unavailable`.

| Mechanism | Meaning |
|---|---|
| `namespaces` | Linux namespaces for process, network, and mount isolation |
| `seccomp` | System call filtering |
| `landlock` | File access restriction |
| `cgroups` | cgroups v2 resource control |
| `portal` | xdg-desktop-portal integration |

```json
{
  "mechanisms": {
    "namespaces": "available",
    "seccomp": "available",
    "landlock": "unavailable",
    "cgroups": "available",
    "portal": "available"
  }
}
```

- The mechanism set **MUST** be the primary value used for policy decisions.
- A mechanism **MUST** be reported `available` only if it is present and usable
  for the current execution.
- The mechanism set **MUST** be shown in `veyr run` output and in `veyr info`.

#### Derived labels

For compact display, the following labels are derived from the mechanism set.
They are **presentation only** and **MUST NOT** be used for policy decisions.

| Label | Derived when |
|---|---|
| `S0` Unconfined | No isolation mechanism is active (Portable mode only) |
| `S1` Basic | `namespaces` available |
| `S2` Standard | `namespaces` and `seccomp` available |
| `S3` Enhanced | `namespaces`, `seccomp`, and `landlock` available |
| `S4` Full | `namespaces`, `seccomp`, `landlock`, `cgroups`, and `portal` available |

- The displayed label **MUST** be the highest label whose requirements are all
  satisfied.
- A label **MUST NOT** be displayed if any of its requirements is unavailable.
- Because mechanisms are independent, a host may report, for example,
  `namespaces` and `landlock` available while `seccomp` is unavailable; the
  mechanism set is authoritative and the derived label is `S1`.

### 3.4 Filesystem view

In Sandbox mode, the application **MUST** see:

- Its own deployment root, read-only.
- Its Runtime modules, read-only.
- A private writable data directory.
- A private `/tmp`.
- Only the host paths explicitly granted by permissions.

The application **MUST NOT** see the host's `/usr`, `/lib`, `/etc`, or home
directory unless granted.

### 3.5 Process and network isolation

- The application **MUST** run in its own PID namespace.
- Network access **MUST** be denied unless the `network` permission is granted.
- When network is granted, the application **MUST** receive only the granted scope
  (internet, local network, or both).

---

## 4. Host Integration

| Target | Technology | Notes |
|---|---|---|
| Wayland | Wayland protocol | Preferred display path |
| X11 | X11 socket | Supported, including Xwayland |
| File picker | XDG Desktop Portal | Preferred over direct filesystem grants |
| Notifications | Desktop Notifications | Via portal where available |
| Audio | PipeWire | Playback and recording are separate permissions |
| Device access | Portal / udev integration | Camera, USB, GPU |
| IPC | D-Bus | Scoped to granted names |

### 4.1 Display

- Wayland **SHOULD** be used when available.
- X11 **MAY** be used when Wayland is unavailable or the application requires it.
- The display permission **MUST** list the protocols the application may use.

### 4.2 GPU

- GPU access **MUST** be granted explicitly through the device permission.
- Veyra **MUST** check host GPU driver ABI compatibility with the Runtime's
  graphics libraries before granting GPU access, using the Runtime's
  `host_requirements.gpu_drivers` declaration (`runtime.md`, Section 4.5).
- The check **MUST** compare the host's reported interface versions (`vulkan`,
  `opengl`, `egl`) against every declared range for that interface.
- An incompatible driver **MUST** produce a diagnostic naming the interface, the
  host version, and the supported range; it **MUST NOT** silently fall back.
- If the application requires GPU access and the driver is incompatible, execution
  **MUST** fail unless the user explicitly accepts software rendering or no GPU
  access.
- The compatibility check result **MAY** be cached per host and driver version.
  A cache entry **MUST** include the host driver version and the Runtime's
  `host_requirements` digest; it **MUST** be invalidated when either changes.
- A cached result **MUST NOT** be used to skip the capability check when the
  driver version or Runtime requirements have changed.
- The cache **MUST** be stored in the user's state directory and **MUST NOT** be
  shared between users.
- The cache **MUST** be invalidated on kernel version changes as well as driver
  version changes; the cache key **MUST** include the kernel release string.

### 4.3 D-Bus

- D-Bus access **MUST** be scoped to the names the application declares.
- The session bus **MUST NOT** be exposed wholesale.
- When `xdg-dbus-proxy` is available, Veyra **MUST** start a filtered proxy
  (`--filter`, `--talk=<name>` for each declared name plus
  `org.freedesktop.DBus`) and bind only the proxy socket into the sandbox.
- When `xdg-dbus-proxy` is unavailable, Veyra **MUST** report a warning that
  name-level filtering is unavailable; it **MUST NOT** silently expose the
  session bus as if it were filtered.

### 4.4 Audio

- Audio playback and recording are separate permissions.
- When either is granted, Veyra binds the host PipeWire socket
  (`$XDG_RUNTIME_DIR/pipewire-0`) into the sandbox and sets
  `PIPEWIRE_RUNTIME_DIR`.
- When the PulseAudio compatibility socket exists, it is bound as well.
- When recording is denied, the application is granted playback only and Veyra
  reports that recording is not available.

### 4.5 Devices

- Camera access binds `/dev/video*` devices into the sandbox.
- USB access binds `/dev/bus/usb`.
- GPU access binds `/dev/dri` and is subject to the compatibility check in
  Section 4.2.
- If a requested device is not present on the host, Veyra reports a warning and
  does not silently pretend the device is available.

### 4.6 Portal

- When the host provides xdg-desktop-portal and the application declares D-Bus
  access, Veyra exposes the portal service name to the application.
- File access through the portal is preferred over direct filesystem grants.

---

## 5. Execution Lifecycle

A `veyr run` invocation **MUST** perform these steps in order:

1. Resolve the application (installed ID, `.vapp` path, or `.vapply` path).
2. Verify the package or deployment integrity.
3. Resolve the Runtime per `runtime.md`.
4. Load the manifest and permission policy.
5. Inspect host capabilities and compute the security state (mechanism set).
6. If the requested mode or security state requires confirmation, prompt the user.
7. Construct the execution environment (namespaces, mounts, filters).
8. Execute the entrypoint.
9. Propagate the exit status.
10. Clean up temporary resources.

A failure in steps 1–7 **MUST** prevent execution and report a specific error.

---

## 6. Portable Execution

Portable execution (`.vapp` without installation) **MUST**:

- Extract or mount the package content into a temporary, read-only view.
- Use the bundled Runtime when the package type is `portable`.
- Use an installed Shared Runtime when the package type is `standard` and a
  matching Runtime is available.
- Store application data in a portable data directory when portable data mode is
  enabled; otherwise use the user data directory.
- Leave no persistent state on the host unless the user enables it.

---

## 7. Resource Control

- cgroups v2 **MAY** be used to limit CPU, memory, and process count.
- Resource limits **MUST** be declared in the manifest's `resources` object
  (`manifest.md` Section 10.4) if they are enforced.
- On systemd hosts, Veyra applies limits with a transient user scope
  (`systemd-run --user --scope` with `MemoryMax`, `TasksMax`, `CPUQuota`).
- When no systemd user manager is available, Veyra creates a cgroup directory
  under the delegated user cgroup and attaches the child process to it.
- If cgroups v2 is unavailable, resource limits **MUST NOT** be silently dropped;
  the reduced security state **MUST** be reported.

---

## 8. Error Handling

| Condition | Error class |
|---|---|
| Application not found | `AppNotFound` |
| Integrity verification failed | `IntegrityError` |
| Runtime missing or incompatible | `RuntimeError` |
| Requested mode unsupported | `ModeUnsupported` |
| Required sandbox mechanism unavailable | `SandboxUnavailable` |
| Permission denied by policy | `PermissionDenied` |
| Host integration unavailable | `HostIntegrationError` |

---

## 9. Conformance

An implementation conforms to this specification if it:

1. Defaults to Sandbox mode.
2. Inspects host capabilities and reports the effective security state.
3. Never silently ignores an unavailable security mechanism.
4. Enforces the permission policy from `permissions.md`.
5. Isolates the filesystem, process, and network views per Section 3.
6. Warns explicitly when Portable mode runs without isolation.
7. Follows the lifecycle in Section 5.

---

## 10. Decisions

- Portable isolation profiles are extensible by repositories under a namespaced
  name; they declare mechanisms explicitly and cannot reference built-in profiles.
- The GPU compatibility cache is keyed by host driver version, kernel release,
  and the Runtime's `host_requirements` digest.
- D-Bus name-level scoping is implemented with `xdg-dbus-proxy` (`--filter`
  with `--talk=<name>` rules); the raw session bus socket is never bound when
  the proxy is available.
