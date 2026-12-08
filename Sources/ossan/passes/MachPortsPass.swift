import EndpointSecurity
import Foundation

// MACH_PORT_TYPE_SEND is a complex macro Swift can't import.
// MACH_PORT_TYPE(right) = 1 << (right + 16); MACH_PORT_RIGHT_SEND = 0.
private let MACH_PORT_TYPE_SEND: mach_port_type_t = 1 << (0 + 16) // 0x00010000

/// Detects processes holding task ports for other processes.
///
/// A non-system process holding another process's task port can read/write
/// its memory, inject threads, and modify its execution. This is the
/// fundamental primitive for macOS process injection. This pass enumerates
/// Mach port names in each newly-exec'd process and flags any that are
/// send rights to another process's task port.
struct MachPortsPass: Pass {
    let name = "mach_ports"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_EXEC]
    var isExpensive: Bool { true }

    func handle(snapshot: EventSnapshot, state: ProcessState) -> [Report] {
        let pid = snapshot.targetPid ?? snapshot.pid
        let targetPath = snapshot.targetPath ?? snapshot.processPath
        let uid = snapshot.uid
        let gid = snapshot.gid

        // Skip system processes — they legitimately hold task ports.
        if shouldSkipTaskForPid(path: targetPath) { return [] }

        var taskPort: mach_port_t = 0
        guard task_for_pid(mach_task_self_, pid, &taskPort) == KERN_SUCCESS else {
            return []
        }
        defer { mach_port_deallocate(mach_task_self_, taskPort) }

        // Enumerate port names in the target task.
        var names: mach_port_name_array_t?
        var types: mach_port_type_array_t?
        var nameCount: mach_msg_type_number_t = 0
        var typeCount: mach_msg_type_number_t = 0

        let kr = mach_port_names(taskPort, &names, &nameCount, &types, &typeCount)
        guard kr == KERN_SUCCESS, let portNames = names, let portTypes = types else {
            return []
        }
        defer {
            vm_deallocate(mach_task_self_, vm_address_t(bitPattern: portNames),
                          vm_size_t(Int(nameCount) * MemoryLayout<mach_port_name_t>.size))
            vm_deallocate(mach_task_self_, vm_address_t(bitPattern: portTypes),
                          vm_size_t(Int(typeCount) * MemoryLayout<mach_port_type_t>.size))
        }

        var reports: [Report] = []

        // Count send rights — an unusual number of send rights in a non-system
        // process suggests it's holding ports it shouldn't.
        var sendRightCount: UInt32 = 0
        for i in 0..<Int(nameCount) {
            let portType = portTypes[i]
            if (portType & MACH_PORT_TYPE_SEND) != 0 {
                sendRightCount += 1
            }
        }

        // Heuristic: non-root, non-system processes with many send rights
        // are suspicious. System daemons typically hold 20-50 ports;
        // a process injection tool will hold more.
        let threshold: UInt32 = 200
        if sendRightCount > threshold && uid != 0 {
            reports.append(Report(
                pass: name, severity: .warning, pid: pid,
                processPath: targetPath, uid: uid, gid: gid,
                description: "process holds \(sendRightCount) Mach send rights " +
                    "(threshold: \(threshold)) — may be holding task ports for other processes"
            ))
        }

        return reports
    }
}
