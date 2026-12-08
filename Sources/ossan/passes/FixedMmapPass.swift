import EndpointSecurity
import Foundation

/// Detects MAP_FIXED mmaps that could silently clobber existing mappings.
///
/// Equivalent to OS-SANITIZER's `fixed_mmap` pass. MAP_FIXED forces the kernel
/// to place a mapping at an exact address, silently unmapping anything already
/// there. This is a common exploitation primitive and a frequent source of bugs.
///
/// Since the ES NOTIFY_MMAP event does not expose the requested virtual address,
/// this pass simply flags any MAP_FIXED usage — it is inherently dangerous and
/// rare in well-behaved code. Hypervisors and debuggers are excluded via the
/// system path filter.
struct FixedMmapPass: Pass {
    let name = "fixed_mmap"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_MMAP]

    func handle(message: es_message_t, state: ProcessState) -> [Report] {
        let mmap = message.event.mmap
        let flags = mmap.flags

        guard (flags & MAP_FIXED) != 0 else { return [] }

        let processPath = message.processPath
        guard !shouldSkipTaskForPid(path: processPath) else { return [] }

        let pid = message.processPid
        let uid = message.processUID
        let gid = message.processGID

        let sourcePath = esStringToSwift(mmap.source.pointee.path)
        let filePos = mmap.file_pos
        let prot = mmap.protection

        let flagsHex = "0x\(String(flags, radix: 16))"
        let protStr = protString(prot)
        let desc = "MAP_FIXED mmap (flags: \(flagsHex), prot: \(protStr), " +
            "file_pos: 0x\(String(filePos, radix: 16))) \u{2014} " +
            "silently overwrites any existing mapping at the target address"

        return [Report(
            pass: name,
            severity: .warning,
            pid: pid,
            processPath: processPath,
            uid: uid,
            gid: gid,
            description: desc,
            filePath: sourcePath.isEmpty ? nil : sourcePath
        )]
    }

    private func protString(_ prot: Int32) -> String {
        var parts: [String] = []
        if (prot & PROT_READ) != 0 { parts.append("READ") }
        if (prot & PROT_WRITE) != 0 { parts.append("WRITE") }
        if (prot & PROT_EXEC) != 0 { parts.append("EXEC") }
        return parts.isEmpty ? "NONE" : parts.joined(separator: "|")
    }
}
