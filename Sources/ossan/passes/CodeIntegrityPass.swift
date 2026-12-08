import EndpointSecurity
import Foundation

/// Detects in-memory code modification by comparing executable pages against
/// the on-disk binary.
///
/// When a process execs, this pass reads the __TEXT segment from the on-disk
/// Mach-O and compares it against the in-memory copy. Differences indicate
/// runtime patching, function hooking (Frida, Substrate), or code injection.
///
/// This is an expensive pass — it reads both disk and process memory per exec.
/// Consider enabling only for targeted monitoring via --passes.
struct CodeIntegrityPass: Pass {
    let name = "code_integrity"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_EXEC]
    var isExpensive: Bool { true }

    /// Skip system binaries to reduce noise and cost.
    private static let skipPrefixes = [
        "/usr/", "/bin/", "/sbin/",
        "/System/", "/Library/Apple/",
        "/Applications/Xcode",
    ]

    func handle(snapshot: EventSnapshot, state: ProcessState) -> [Report] {
        let pid = snapshot.targetPid ?? snapshot.pid
        let targetPath = snapshot.targetPath ?? snapshot.processPath
        let uid = snapshot.uid
        let gid = snapshot.gid

        for prefix in Self.skipPrefixes {
            if targetPath.hasPrefix(prefix) { return [] }
        }

        var taskPort: mach_port_t = 0
        guard task_for_pid(mach_task_self_, pid, &taskPort) == KERN_SUCCESS else {
            return []
        }
        defer { mach_port_deallocate(mach_task_self_, taskPort) }

        // Find the __TEXT segment in the on-disk binary.
        guard let diskText = readTextSegmentFromDisk(path: targetPath) else {
            return []
        }

        // Read the corresponding region from process memory.
        guard let memText = readMemory(task: taskPort, address: diskText.vmaddr, size: diskText.size) else {
            return []
        }

        // Compare.
        var reports: [Report] = []
        let diskBytes = [UInt8](diskText.data)
        let memBytes = [UInt8](memText)
        let compareLen = min(diskBytes.count, memBytes.count)

        var diffCount = 0
        var firstDiffOffset: Int?
        for i in 0..<compareLen {
            if diskBytes[i] != memBytes[i] {
                diffCount += 1
                if firstDiffOffset == nil {
                    firstDiffOffset = i
                }
            }
        }

        if diffCount > 0 {
            reports.append(Report(
                pass: name, severity: .error, pid: pid,
                processPath: targetPath, uid: uid, gid: gid,
                description: "__TEXT segment modified in memory: " +
                    "\(diffCount) byte(s) differ, first at offset 0x\(String(firstDiffOffset!, radix: 16)) " +
                    "from vmaddr 0x\(String(diskText.vmaddr, radix: 16))",
                filePath: targetPath
            ))
        }

        return reports
    }

    // MARK: - Mach-O parsing

    private struct TextSegment {
        let vmaddr: UInt64
        let size: UInt64
        let data: Data
    }

    private func readTextSegmentFromDisk(path: String) -> TextSegment? {
        guard let fileData = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
            return nil
        }
        guard fileData.count >= MemoryLayout<mach_header_64>.size else { return nil }

        return fileData.withUnsafeBytes { buf -> TextSegment? in
            guard let base = buf.baseAddress else { return nil }

            let header = base.assumingMemoryBound(to: mach_header_64.self).pointee
            guard header.magic == MH_MAGIC_64 else { return nil }

            var offset = MemoryLayout<mach_header_64>.size
            for _ in 0..<header.ncmds {
                guard offset + MemoryLayout<load_command>.size <= fileData.count else { break }
                let cmd = base.advanced(by: offset).assumingMemoryBound(to: load_command.self).pointee

                if cmd.cmd == LC_SEGMENT_64 {
                    let seg = base.advanced(by: offset).assumingMemoryBound(to: segment_command_64.self).pointee
                    let segname = withUnsafeBytes(of: seg.segname) { raw in
                        String(cString: raw.baseAddress!.assumingMemoryBound(to: CChar.self))
                    }
                    if segname == "__TEXT" {
                        let fileOff = Int(seg.fileoff)
                        let fileSize = Int(seg.filesize)
                        guard fileOff + fileSize <= fileData.count else { return nil }
                        let data = fileData[fileOff..<fileOff + fileSize]
                        return TextSegment(vmaddr: seg.vmaddr, size: seg.filesize, data: Data(data))
                    }
                }
                offset += Int(cmd.cmdsize)
            }
            return nil
        }
    }

    private func readMemory(task: mach_port_t, address: UInt64, size: UInt64) -> Data? {
        // Read in chunks to avoid oversized reads.
        let chunkSize: mach_vm_size_t = 4096 * 256 // 1MB chunks
        var result = Data()
        var remaining = size
        var addr = mach_vm_address_t(address)

        while remaining > 0 {
            let readSize = min(mach_vm_size_t(remaining), chunkSize)
            var data: vm_offset_t = 0
            var dataCnt: mach_msg_type_number_t = 0
            let kr = mach_vm_read(task, addr, readSize, &data, &dataCnt)
            guard kr == KERN_SUCCESS else { return nil }
            result.append(Data(bytes: UnsafeRawPointer(bitPattern: UInt(data))!,
                               count: Int(dataCnt)))
            vm_deallocate(mach_task_self_, data, vm_size_t(dataCnt))
            addr += mach_vm_address_t(dataCnt)
            remaining -= UInt64(dataCnt)
        }

        return result
    }
}
