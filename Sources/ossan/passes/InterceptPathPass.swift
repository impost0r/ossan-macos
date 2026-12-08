import EndpointSecurity
import Foundation

/// Detects file opens where intermediary path components could be intercepted by an attacker.
///
/// Equivalent to OS-SANITIZER's `intercept_path` pass. For each opened file,
/// walks the directory hierarchy checking if any component is writable by a user
/// other than root or the opener. If so, an attacker could replace a symlink or
/// directory to redirect the operation.
struct InterceptPathPass: Pass {
    let name = "intercept_path"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_OPEN]

    /// Paths where non-root ownership of components is expected.
    private static let ignoredPrefixes: [String] = [
        "/dev/",
        "/private/tmp/",
        "/tmp/",
        "/private/var/folders/",
        "/Users/",  // User home dirs are expected to be user-owned
    ]

    func handle(message: es_message_t, state: ProcessState) -> [Report] {
        let openerUID = message.processUID

        // Only interesting when running as root or a privileged user
        guard openerUID == 0 else { return [] }

        let open = message.event.open
        let fileToken = open.file.pointee.path
        let filePath = esStringToSwift(fileToken)

        for prefix in Self.ignoredPrefixes {
            if filePath.hasPrefix(prefix) { return [] }
        }

        // Walk path components and check directory ownership
        let interceptors = findInterceptors(path: filePath, openerUID: openerUID)
        guard !interceptors.isEmpty else { return [] }

        let interactorDescs = interceptors.map { i in
            "\(i.component) (writable by uid \(i.uid))"
        }

        let desc = "path may be intercepted via: \(interactorDescs.joined(separator: ", "))"

        // Severity depends on access mode — we approximate by checking if it's executable
        let severity: Severity = .warning

        return [Report(
            pass: name,
            severity: severity,
            pid: message.processPid,
            processPath: message.processPath,
            uid: openerUID,
            gid: message.processGID,
            description: desc,
            filePath: filePath
        )]
    }

    // MARK: - Path analysis

    private struct Interceptor {
        let component: String
        let uid: uid_t
    }

    private func findInterceptors(path: String, openerUID: uid_t) -> [Interceptor] {
        var result: [Interceptor] = []

        // Resolve to absolute path components
        let url = URL(fileURLWithPath: path).standardized
        var components = url.pathComponents
        if components.first == "/" {
            components.removeFirst()
        }

        // Build each prefix path and stat the directory
        var current = "/"
        for component in components.dropLast() {
            current = URL(fileURLWithPath: current).appendingPathComponent(component).path

            var sb = stat()
            guard lstat(current, &sb) == 0 else { continue }

            let dirUID = sb.st_uid
            let mode = sb.st_mode

            // Check if someone other than root or the opener can write
            if dirUID != 0 && dirUID != openerUID && (mode & S_IWUSR) != 0 {
                result.append(Interceptor(component: current, uid: dirUID))
            }
            if (mode & S_IWOTH) != 0 {
                result.append(Interceptor(component: current + " [world-writable]", uid: dirUID))
            }

            // Check for symlinks — if a symlink, the owner of the symlink matters
            if (sb.st_mode & S_IFMT) == S_IFLNK {
                if dirUID != 0 && dirUID != openerUID {
                    result.append(Interceptor(
                        component: current + " [symlink owned by \(dirUID)]",
                        uid: dirUID
                    ))
                }
            }
        }

        return result
    }
}
