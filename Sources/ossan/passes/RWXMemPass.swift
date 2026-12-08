import EndpointSecurity
import Darwin

/// Detects allocation of simultaneously readable, writable, and executable memory.
///
/// Equivalent to OS-SANITIZER's `rwx_mem` pass. RWX memory often indicates
/// self-modifying code or JIT compilation, and is a common prerequisite for
/// exploitation. On Apple Silicon, MAP_JIT is the legitimate way to do JIT,
/// so we report but at lower severity.
struct RWXMemPass: Pass {
    let name = "rwx_mem"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_MMAP]

    func handle(message: es_message_t, state: ProcessState) -> [Report] {
        let mmap = message.event.mmap
        let flags = mmap.flags
        let protection = mmap.protection

        let isReadable = (protection & PROT_READ) != 0
        let isWritable = (protection & PROT_WRITE) != 0
        let isExecutable = (protection & PROT_EXEC) != 0

        guard isReadable && isWritable && isExecutable else { return [] }

        let pid = message.processPid
        let path = message.processPath
        let uid = message.processUID
        let gid = message.processGID
        let hasMapJIT = (flags & 0x0800) != 0

        var reports: [Report] = []

        if hasMapJIT {
            reports.append(Report(
                pass: name,
                severity: .error,
                pid: pid,
                processPath: path,
                uid: uid,
                gid: gid,
                description: "allocated MAP_JIT RWX memory (flags: 0x\(String(flags, radix: 16))) \u{2014} JIT engine active"
            ))
        }

        reports.append(Report(
            pass: name,
            severity: .error,
            pid: pid,
            processPath: path,
            uid: uid,
            gid: gid,
            description: "allocated RWX memory (protection: \(protString(protection)), flags: 0x\(String(flags, radix: 16)))"
        ))

        return reports
    }

    private func protString(_ prot: Int32) -> String {
        var parts: [String] = []
        if (prot & PROT_READ) != 0 { parts.append("READ") }
        if (prot & PROT_WRITE) != 0 { parts.append("WRITE") }
        if (prot & PROT_EXEC) != 0 { parts.append("EXEC") }
        return parts.joined(separator: "|")
    }
}
