import EndpointSecurity
import Foundation

/// Scans a newly-exec'd process's memory regions for RWX pages.
///
/// Unlike `rwx_mem` (which catches new mmap calls), this pass inspects the
/// full virtual address space of a process immediately after exec using
/// `task_for_pid` + `mach_vm_region`. This catches RWX regions inherited
/// from the runtime, loader, or JIT engines that were mapped before
/// monitoring started.
struct MemRegionsPass: Pass {
    let name = "mem_regions"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_EXEC]
    var isExpensive: Bool { true }

    func handle(snapshot: EventSnapshot, state: ProcessState) -> [Report] {
        let pid = snapshot.targetPid ?? snapshot.pid
        let targetPath = snapshot.targetPath ?? snapshot.processPath
        let uid = snapshot.uid
        let gid = snapshot.gid

        guard !shouldSkipTaskForPid(path: targetPath) else { return [] }

        var taskPort: mach_port_t = 0
        guard task_for_pid(mach_task_self_, pid, &taskPort) == KERN_SUCCESS else {
            return []
        }
        defer { mach_port_deallocate(mach_task_self_, taskPort) }

        var reports: [Report] = []
        var address: mach_vm_address_t = 0

        while true {
            var size: mach_vm_size_t = 0
            var info = vm_region_basic_info_data_64_t()
            var infoCount = mach_msg_type_number_t(
                MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<Int32>.size
            )
            var objectName: mach_port_t = 0

            let regionResult = withUnsafeMutablePointer(to: &info) { infoPtr in
                infoPtr.withMemoryRebound(to: Int32.self, capacity: Int(infoCount)) { intPtr in
                    mach_vm_region(taskPort, &address, &size, VM_REGION_BASIC_INFO_64,
                                   intPtr, &infoCount, &objectName)
                }
            }
            guard regionResult == KERN_SUCCESS else { break }

            let prot = info.protection
            let isRWX = (prot & VM_PROT_READ) != 0
                && (prot & VM_PROT_WRITE) != 0
                && (prot & VM_PROT_EXECUTE) != 0

            if isRWX {
                let desc = "process has RWX memory region at " +
                    "0x\(String(address, radix: 16))-0x\(String(address + size, radix: 16)) " +
                    "(\(ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .memory)))"
                reports.append(Report(
                    pass: name, severity: .error, pid: pid,
                    processPath: targetPath, uid: uid, gid: gid,
                    description: desc
                ))
            }

            address += size
        }

        return reports
    }
}
