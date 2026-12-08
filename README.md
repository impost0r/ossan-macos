# ossan-macos

**OS-SANITIZER for macOS** — system-wide dynamic defect inference via Apple's Endpoint Security framework.

A port of the [OS-SANITIZER](https://www.usenix.org/conference/usenixsecurity26) concept (Crump et al., USENIX Security 2026) from Linux/eBPF to macOS/Endpoint Security. Monitors runtime events across all processes to infer the presence of latent defects without requiring source code, recompilation, or observed failures.

## Detection Passes

| Pass | Description | Severity | ES Events |
|------|-------------|----------|-----------|
| `rwx_mem` | Detects simultaneously readable, writable, and executable memory allocations | warning/info | `NOTIFY_MMAP` |
| `sec_file_open` | Detects files opened with world-writable or unsafe permissions | warning | `NOTIFY_OPEN` |
| `intercept_path` | Detects file opens where path components could be intercepted by an attacker | warning | `NOTIFY_OPEN` |
| `exec_safety` | Detects execution of non-root-owned binaries by root, world-writable executables | error/warning | `NOTIFY_EXEC` |

### Mapping from OS-SANITIZER (Linux/eBPF)

The original OS-SANITIZER implements 16 passes using eBPF's kernel-level instrumentation. On macOS, the Endpoint Security framework provides system call-level monitoring but cannot attach to individual userspace library functions. This means passes requiring userspace probes (e.g., `memcpy`, `strcpy`, `printf_mut`, `gets`) cannot be directly ported. The four passes above cover the feasible subset: fault-prone system interactions, environmental defects, and unsafe execution patterns.

## Requirements

1. **macOS 13+** (Ventura or later)
2. **Endpoint Security entitlement** — the binary must be signed with `com.apple.developer.endpoint-security.client`
3. **Full Disk Access** — grant in System Settings > Privacy & Security > Full Disk Access
4. **Root privileges** — run with `sudo`

## Building

```bash
swift build
```

## Signing

### Xcode (recommended)

The project includes an Xcode project for proper code signing with a development team:

```bash
# Generate/regenerate the Xcode project (requires xcodegen)
make xcode
```

Then open `ossan-macos.xcodeproj` in Xcode:
1. Select the **ossan** target
2. Go to **Signing & Capabilities**
3. Switch **Signing** to **Automatic** and select your **Team**
4. Build (Cmd+B)

Xcode will sign the binary with Hardened Runtime and the ES entitlement using your provisioning profile.

### Command-line (ad-hoc)

For development without Xcode, ad-hoc sign via Make:

```bash
make sign                           # debug build + ad-hoc sign
make sign-release                   # release build + ad-hoc sign
make sign IDENTITY="Developer ID Application: Your Name (TEAMID)"  # real identity
```

> **Note:** Ad-hoc signed binaries with the ES entitlement will be killed by macOS unless SIP is partially disabled or the binary has Full Disk Access.

## Usage

```bash
# Run with all passes, minimum severity info
sudo .build/debug/ossan

# Only report warnings and errors
sudo .build/debug/ossan --severity warning

# Enable specific passes only
sudo .build/debug/ossan --passes rwx_mem,exec_safety

# Exclude specific processes from monitoring
sudo .build/debug/ossan --exclude-process /usr/sbin/syslogd,/usr/libexec/airportd
```

## Output Format

Reports follow the OS-SANITIZER format:

```
[WARN ossan/sec_file_open] /usr/bin/example (pid: 12345), acting as root:wheel, opened file with unsafe permissions (mode: 0o666): world-writable [/tmp/config.json] @ 2026-04-19 12:00:00.000
[ERROR ossan/exec_safety] /bin/zsh (pid: 500), acting as root:wheel, root executing binary owned by uid 501 — binary owner can replace it to escalate privileges [/Users/bob/malicious] @ 2026-04-19 12:00:01.000
```

## Architecture

```
Sources/ossan/
├── OssanCommand.swift      # CLI entry point (ArgumentParser)
├── ESClient.swift           # ES client lifecycle and event dispatch
├── Pass.swift               # Pass protocol + ES message helpers
├── Report.swift             # Report struct and formatting
├── Severity.swift           # info/warning/error severity levels
├── ProcessState.swift       # Per-process state (eBPF map equivalent)
└── passes/
    ├── RWXMemPass.swift         # RWX memory detection
    ├── SecFileOpenPass.swift     # Unsafe file permission detection
    ├── InterceptPathPass.swift   # Path interception detection
    └── ExecSafetyPass.swift      # Unsafe execution pattern detection
```

Each pass implements the `Pass` protocol:
- `name` — identifier used in reports
- `requiredEvents` — ES event types to subscribe to
- `handle(message:state:)` — receives events, returns `Report?` if suspicious

The `ESClient` aggregates required events from all passes, creates a single ES client, and dispatches events to matching passes on a dedicated dispatch queue.

## Limitations

- **No userspace function probes.** Unlike eBPF's uprobes, ES cannot attach to individual C library functions. Passes like `memcpy`, `strcpy`, `printf_mut`, `gets`, `snprintf`, and `filep_unlocked` from OS-SANITIZER cannot be ported.
- **Entitlement requirement.** The ES entitlement is only available via Apple Developer Program enrollment and requires Apple approval for distribution.
- **No AUTH events used.** This tool is observe-only (NOTIFY events). It does not block or modify any operations.
- **Performance.** ES event delivery has inherent overhead. High-frequency events (like `NOTIFY_OPEN` on a busy system) may produce significant load. Use `--passes` to limit scope.
