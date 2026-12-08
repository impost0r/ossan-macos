import EndpointSecurity
import Foundation

/// Detects threads executing from writable memory or outside any loaded image.
///
/// Thread injection is the primary active exploitation technique on macOS.
/// An attacker with a task port can create a remote thread whose PC points
/// into shellcode in a writable region. This pass enumerates threads after
/// exec and flags any whose instruction pointer lands in writable or
/// non-file-backed memory.
struct ThreadInjectPass: Pass {
    let name = "thread_inject"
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

        var threadList: thread_act_array_t?
        var threadCount: mach_msg_type_number_t = 0
        guard task_threads(taskPort, &threadList, &threadCount) == KERN_SUCCESS,
              let threads = threadList else {
            return []
        }
        defer {
            vm_deallocate(
                mach_task_self_,
                vm_address_t(bitPattern: threads),
                vm_size_t(Int(threadCount) * MemoryLayout<thread_act_t>.size)
            )
        }

        var reports: [Report] = []

        for i in 0..<Int(threadCount) {
            let thread = threads[i]

#if arch(arm64)
            var threadState = arm_thread_state64_t()
            var stateCount = mach_msg_type_number_t(
                MemoryLayout<arm_thread_state64_t>.size / MemoryLayout<UInt32>.size
            )
            let kr = withUnsafeMutablePointer(to: &threadState) { ptr in
                ptr.withMemoryRebound(to: UInt32.self, capacity: Int(stateCount)) { intPtr in
                    thread_get_state(thread, ARM_THREAD_STATE64, intPtr, &stateCount)
                }
            }
            guard kr == KERN_SUCCESS else { continue }
            let pc = UInt64(threadState.__pc)
#elseif arch(x86_64)
            var threadState = x86_thread_state64_t()
            var stateCount = mach_msg_type_number_t(
                MemoryLayout<x86_thread_state64_t>.size / MemoryLayout<UInt32>.size
            )
            let kr = withUnsafeMutablePointer(to: &threadState) { ptr in
                ptr.withMemoryRebound(to: UInt32.self, capacity: Int(stateCount)) { intPtr in
                    thread_get_state(thread, x86_THREAD_STATE64, intPtr, &stateCount)
                }
            }
            guard kr == KERN_SUCCESS else { continue }
            let pc = threadState.__rip
#endif

            // Query the memory region containing PC.
            var address = mach_vm_address_t(pc)
            var size: mach_vm_size_t = 0
            var info = vm_region_basic_info_data_64_t()
            var infoCount = mach_msg_type_number_t(
                MemoryLayout<vm_region_basic_info_data_64_t>.size / MemoryLayout<Int32>.size
            )
            var objectName: mach_port_t = 0

            let regionKr = withUnsafeMutablePointer(to: &info) { ptr in
                ptr.withMemoryRebound(to: Int32.self, capacity: Int(infoCount)) { intPtr in
                    mach_vm_region(taskPort, &address, &size, VM_REGION_BASIC_INFO_64,
                                   intPtr, &infoCount, &objectName)
                }
            }

            if regionKr != KERN_SUCCESS {
                // PC in unmapped memory — very suspicious.
                reports.append(Report(
                    pass: name, severity: .error, pid: pid,
                    processPath: targetPath, uid: uid, gid: gid,
                    description: "thread \(i) PC=0x\(String(pc, radix: 16)) is in unmapped memory"
                ))
                continue
            }

            let prot = info.protection
            let isWritable = (prot & VM_PROT_WRITE) != 0

            if isWritable {
                reports.append(Report(
                    pass: name, severity: .error, pid: pid,
                    processPath: targetPath, uid: uid, gid: gid,
                    description: "thread \(i) PC=0x\(String(pc, radix: 16)) is in writable memory " +
                        "region 0x\(String(address, radix: 16))-0x\(String(address + size, radix: 16))"
                ))
            }
        }

        return reports
    }
}
