import EndpointSecurity
import Darwin

/// Detects dylib injection and hijacking vectors on process exec.
///
/// Checks for:
/// 1. DYLD_INSERT_LIBRARIES in the process environment — the primary
///    macOS mechanism for library injection (analogous to LD_PRELOAD).
/// 2. DYLD_LIBRARY_PATH / DYLD_FRAMEWORK_PATH overrides that could
///    redirect legitimate library loads to attacker-controlled paths.
/// 3. Executable images loaded from user-writable directories when the
///    process runs as root (via task_for_pid + dyld image enumeration).
struct DylibHijackPass: Pass {
    let name = "dylib_hijack"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_EXEC]
    var isExpensive: Bool { true }

    /// Environment variables that indicate injection or path hijacking.
    private static let suspiciousEnvVars: [String: Severity] = [
        "DYLD_INSERT_LIBRARIES": .error,
        "DYLD_LIBRARY_PATH": .warning,
        "DYLD_FRAMEWORK_PATH": .warning,
    ]

    func handle(snapshot: EventSnapshot, state: ProcessState) -> [Report] {
        let targetPath = snapshot.targetPath ?? snapshot.processPath
        let pid = snapshot.targetPid ?? snapshot.pid
        let uid = snapshot.uid
        let gid = snapshot.gid

        var reports: [Report] = []

        // Scan environment variables of the exec'd process.
        for envStr in snapshot.environment {

            for (varName, severity) in Self.suspiciousEnvVars {
                let prefix = varName + "="
                guard envStr.hasPrefix(prefix) else { continue }
                let value = String(envStr.dropFirst(prefix.count))

                let desc: String
                if varName == "DYLD_INSERT_LIBRARIES" {
                    desc = "process launched with \(varName)=\(value) — " +
                        "injected libraries will execute in this process"
                } else {
                    desc = "process launched with \(varName)=\(value) — " +
                        "library search path override may redirect loads"
                }

                reports.append(Report(
                    pass: name,
                    severity: severity,
                    pid: pid,
                    processPath: targetPath,
                    uid: uid,
                    gid: gid,
                    description: desc
                ))
            }
        }

        // If running as root, check loaded images for user-writable paths.
        if uid == 0 {
            reports.append(contentsOf: checkLoadedImages(
                pid: pid,
                targetPath: targetPath,
                uid: uid,
                gid: gid
            ))
        }

        return reports
    }

    // MARK: - Loaded image analysis (requires task_for_pid)

    private func checkLoadedImages(
        pid: pid_t,
        targetPath: String,
        uid: uid_t,
        gid: gid_t
    ) -> [Report] {
        guard !shouldSkipTaskForPid(path: targetPath) else { return [] }

        var taskPort: mach_port_t = 0
        guard task_for_pid(mach_task_self_, pid, &taskPort) == KERN_SUCCESS else {
            return []
        }
        defer { mach_port_deallocate(mach_task_self_, taskPort) }

        var reports: [Report] = []

        // Use dyld info to enumerate loaded images.
        var allInfo = task_dyld_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_dyld_info_data_t>.size / MemoryLayout<natural_t>.size
        )
        let kr = withUnsafeMutablePointer(to: &allInfo) { ptr in
            ptr.withMemoryRebound(to: Int32.self, capacity: Int(count)) { intPtr in
                task_info(taskPort, task_flavor_t(TASK_DYLD_INFO), intPtr, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return reports }

        // Read the dyld_all_image_infos structure from the target process.
        // The all_image_info_addr field points to dyld_all_image_infos in the
        // target's address space. We read it to get the array of loaded images.
        let infoAddr = allInfo.all_image_info_addr
        guard infoAddr != 0 else { return reports }

        // Alternative approach: read image paths via vmmap-like region scanning.
        // For now, use the simpler PROC_PIDLISTFDS-based approach — scan memory
        // regions and check which files are mapped from user-writable locations.
        var address: mach_vm_address_t = 0
        while true {
            var size: mach_vm_size_t = 0
            var extInfo = vm_region_extended_info_data_t()
            var extCount = mach_msg_type_number_t(
                MemoryLayout<vm_region_extended_info_data_t>.size / MemoryLayout<Int32>.size
            )
            var objectName: mach_port_t = 0

            let regionResult = withUnsafeMutablePointer(to: &extInfo) { ptr in
                ptr.withMemoryRebound(to: Int32.self, capacity: Int(extCount)) { intPtr in
                    mach_vm_region(
                        taskPort,
                        &address,
                        &size,
                        VM_REGION_EXTENDED_INFO,
                        intPtr,
                        &extCount,
                        &objectName
                    )
                }
            }
            guard regionResult == KERN_SUCCESS else { break }

            // Check if this is a mapped file region that's executable.
            let prot = extInfo.protection
            let isExecutable = (prot & VM_PROT_EXECUTE) != 0
            let isFileBacked = extInfo.share_mode == UInt8(SM_COW)
                || extInfo.share_mode == UInt8(SM_SHARED)

            if isExecutable && isFileBacked {
                // Try to resolve the file path via proc_regionfilename.
                var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
                let pathLen = proc_regionfilename(
                    pid, UInt64(address), &pathBuf, UInt32(pathBuf.count)
                )
                if pathLen > 0 {
                    let imagePath = String(cString: pathBuf)
                    // Check if the image is in a user-writable location.
                    if isUserWritablePath(imagePath) {
                        let desc = "root process has executable mapping from " +
                            "user-writable path: \(imagePath)"
                        reports.append(Report(
                            pass: name,
                            severity: .error,
                            pid: pid,
                            processPath: targetPath,
                            uid: uid,
                            gid: gid,
                            description: desc,
                            filePath: imagePath
                        ))
                    }
                }
            }

            address += size
        }

        return reports
    }

    /// Returns true if the path is in a location writable by non-root users.
    private func isUserWritablePath(_ path: String) -> Bool {
        // System libraries and frameworks are not user-writable.
        let safePrefixes = [
            "/usr/lib/",
            "/usr/libexec/",
            "/System/",
            "/Library/Apple/",
            "/Applications/Xcode",
            "/private/var/db/dyld/",
        ]
        for prefix in safePrefixes {
            if path.hasPrefix(prefix) { return false }
        }

        // Check actual file ownership.
        var sb = stat()
        guard stat(path, &sb) == 0 else { return true }
        return sb.st_uid != 0
    }
}
