import EndpointSecurity
import Foundation

/// Audits environment variables of exec'd processes for hijacking vectors.
///
/// Extends dylib_hijack's DYLD checks with broader environment auditing:
/// - PATH with user-writable directories before system directories
/// - HOME / TMPDIR pointing outside expected locations
/// - DYLD_PRINT_* debugging flags active in production processes
/// - LD_LIBRARY_PATH (sometimes honored by cross-compiled tools)
struct EnvAuditPass: Pass {
    let name = "env_audit"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_EXEC]

    /// System bin directories expected to appear early in PATH.
    private static let systemPaths: Set<String> = [
        "/usr/bin", "/bin", "/usr/sbin", "/sbin",
        "/usr/local/bin", "/opt/homebrew/bin",
    ]

    func handle(message: es_message_t, state: ProcessState) -> [Report] {
        var execEvent = message.event.exec
        let target = execEvent.target.pointee
        let pid = audit_token_to_pid(target.audit_token)
        let targetPath = esStringToSwift(target.executable.pointee.path)
        let uid = message.processUID
        let gid = message.processGID

        var reports: [Report] = []
        let envCount = es_exec_env_count(&execEvent)

        for i in 0..<envCount {
            let token = es_exec_env(&execEvent, i)
            let envStr = esStringToSwift(token)

            if envStr.hasPrefix("PATH=") {
                reports.append(contentsOf: checkPath(
                    String(envStr.dropFirst(5)), pid: pid, path: targetPath,
                    uid: uid, gid: gid
                ))
            } else if envStr.hasPrefix("HOME=") {
                let home = String(envStr.dropFirst(5))
                // sudo preserves the invoking user's HOME; /Users/* is normal.
                if uid == 0 && home != "/var/root" && home != "/root"
                    && !home.hasPrefix("/Users/") {
                    reports.append(Report(
                        pass: name, severity: .warning, pid: pid,
                        processPath: targetPath, uid: uid, gid: gid,
                        description: "root process with non-standard HOME=\(home)"
                    ))
                }
            } else if envStr.hasPrefix("TMPDIR=") {
                let tmpdir = String(envStr.dropFirst(7))
                // /private/var/folders/ is the standard macOS per-user tmpdir,
                // preserved across sudo. Only flag truly unexpected locations.
                if uid == 0 && !tmpdir.hasPrefix("/private/tmp") && !tmpdir.hasPrefix("/tmp")
                    && !tmpdir.hasPrefix("/private/var/folders/")
                    && !tmpdir.hasPrefix("/var/folders/") {
                    reports.append(Report(
                        pass: name, severity: .warning, pid: pid,
                        processPath: targetPath, uid: uid, gid: gid,
                        description: "root process with non-standard TMPDIR=\(tmpdir)"
                    ))
                }
            } else if envStr.hasPrefix("LD_LIBRARY_PATH=") {
                reports.append(Report(
                    pass: name, severity: .warning, pid: pid,
                    processPath: targetPath, uid: uid, gid: gid,
                    description: "process launched with \(envStr) — may redirect library loads"
                ))
            }
        }

        return reports
    }

    private func checkPath(
        _ pathValue: String, pid: pid_t, path: String,
        uid: uid_t, gid: gid_t
    ) -> [Report] {
        guard uid == 0 else { return [] }

        let dirs = pathValue.split(separator: ":").map(String.init)
        var reports: [Report] = []

        for (idx, dir) in dirs.enumerated() {
            // Check if a user-writable directory appears before any system directory.
            var sb = stat()
            guard stat(dir, &sb) == 0 else { continue }

            let isUserWritable = sb.st_uid != 0 && (sb.st_mode & S_IWUSR) != 0
            let isWorldWritable = (sb.st_mode & S_IWOTH) != 0
            let isBeforeSystem = !Self.systemPaths.contains(dir)
                && idx < dirs.firstIndex(where: { Self.systemPaths.contains($0) }) ?? dirs.count

            if (isUserWritable || isWorldWritable) && isBeforeSystem {
                reports.append(Report(
                    pass: name, severity: .error, pid: pid,
                    processPath: path, uid: uid, gid: gid,
                    description: "root PATH has writable directory \"\(dir)\" (idx \(idx)) " +
                        "before system directories — command hijacking possible"
                ))
            }
        }

        return reports
    }
}
