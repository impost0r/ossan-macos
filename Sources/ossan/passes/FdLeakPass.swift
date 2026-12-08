import EndpointSecurity
import Foundation

/// Detects privileged file descriptors inherited across exec.
///
/// When a process execs, open FDs are inherited by the new image unless
/// marked close-on-exec. This pass inspects the FD table of newly exec'd
/// processes for descriptors pointing at sensitive files the new process
/// should not have access to (e.g., /etc/shadow, private keys, device nodes).
struct FdLeakPass: Pass {
    let name = "fd_leak"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_EXEC]
    var isExpensive: Bool { true }

    /// Files that should never be inherited across exec by non-root processes.
    private static let sensitivePaths: [String] = [
        "/etc/master.passwd",
        "/etc/sudoers",
        "/private/etc/master.passwd",
        "/private/etc/sudoers",
        "/var/db/dslocal/",
        "/Library/Keychains/",
        "/private/var/db/SystemKey",
    ]

    /// FD count above which we flag the process regardless.
    private static let excessiveFdCount = 1024

    func handle(snapshot: EventSnapshot, state: ProcessState) -> [Report] {
        let pid = snapshot.targetPid ?? snapshot.pid
        let targetPath = snapshot.targetPath ?? snapshot.processPath
        let uid = snapshot.uid
        let gid = snapshot.gid

        // Get the FD count via PROC_PIDLISTFDS.
        let bufSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard bufSize > 0 else { return [] }

        let fdCount = Int(bufSize) / MemoryLayout<proc_fdinfo>.size
        var reports: [Report] = []

        // Flag excessive FD count.
        if fdCount > Self.excessiveFdCount {
            reports.append(Report(
                pass: name, severity: .warning, pid: pid,
                processPath: targetPath, uid: uid, gid: gid,
                description: "process inherited \(fdCount) file descriptors across exec " +
                    "(threshold: \(Self.excessiveFdCount))"
            ))
        }

        // Allocate buffer and read FD info.
        var fdInfos = [proc_fdinfo](repeating: proc_fdinfo(), count: fdCount)
        let actualSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fdInfos,
                                       Int32(fdCount * MemoryLayout<proc_fdinfo>.size))
        guard actualSize > 0 else { return reports }
        let actualCount = Int(actualSize) / MemoryLayout<proc_fdinfo>.size

        for i in 0..<actualCount {
            let fdInfo = fdInfos[i]
            guard fdInfo.proc_fdtype == PROX_FDTYPE_VNODE else { continue }

            // Get the file path for this FD.
            var vnodeInfo = vnode_fdinfowithpath()
            let vnodeSize = proc_pidfdinfo(
                pid, fdInfo.proc_fd, PROC_PIDFDVNODEPATHINFO,
                &vnodeInfo, Int32(MemoryLayout<vnode_fdinfowithpath>.size)
            )
            guard vnodeSize > 0 else { continue }

            let filePath = withUnsafeBytes(of: vnodeInfo.pvip.vip_path) { raw in
                String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
            }

            for sensitive in Self.sensitivePaths {
                if filePath.hasPrefix(sensitive) {
                    reports.append(Report(
                        pass: name, severity: .error, pid: pid,
                        processPath: targetPath, uid: uid, gid: gid,
                        description: "inherited fd \(fdInfo.proc_fd) pointing to " +
                            "sensitive path across exec",
                        filePath: filePath
                    ))
                    break
                }
            }
        }

        return reports
    }
}
