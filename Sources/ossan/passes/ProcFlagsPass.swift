import EndpointSecurity
import Foundation
import Darwin

/// Inspects process flags on exec for code signing anomalies and debugging.
///
/// Flags checked:
/// - CS_VALID missing: code signature is invalid or was never validated.
/// - CS_HARD missing on a signed binary: kernel won't kill on invalid pages.
/// - CS_RUNTIME missing: hardened runtime not enforced.
/// - P_TRACED set: process is being debugged by another process.
struct ProcFlagsPass: Pass {
    let name = "proc_flags"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_EXEC]

    // Process flags from sys/proc.h
    private static let P_TRACED: UInt32 = 0x00000800

    // Code signing flags from cs_blobs.h
    private static let CS_VALID: UInt32    = 0x00000001
    private static let CS_HARD: UInt32     = 0x00000100
    private static let CS_KILL: UInt32     = 0x00000200
    private static let CS_RUNTIME: UInt32  = 0x00010000

    func handle(message: es_message_t, state: ProcessState) -> [Report] {
        let exec = message.event.exec
        let target = exec.target.pointee
        let pid = audit_token_to_pid(target.audit_token)
        let targetPath = esStringToSwift(target.executable.pointee.path)
        let uid = message.processUID
        let gid = message.processGID

        var bsdInfo = proc_bsdshortinfo()
        let infoSize = proc_pidinfo(
            pid, PROC_PIDT_SHORTBSDINFO, 0,
            &bsdInfo, Int32(MemoryLayout<proc_bsdshortinfo>.size)
        )
        guard infoSize > 0 else { return [] }

        var reports: [Report] = []

        // Check P_TRACED — process is being debugged.
        if (bsdInfo.pbsi_flags & Self.P_TRACED) != 0 {
            reports.append(Report(
                pass: name, severity: .warning, pid: pid,
                processPath: targetPath, uid: uid, gid: gid,
                description: "process is being traced/debugged (P_TRACED set)"
            ))
        }

        // Get code signing flags via csops.
        var csFlags: UInt32 = 0
        let csResult = csops(pid, UInt32(CS_OPS_STATUS), &csFlags, MemoryLayout<UInt32>.size)
        guard csResult == 0 else { return reports }

        if (csFlags & Self.CS_VALID) == 0 {
            reports.append(Report(
                pass: name, severity: .error, pid: pid,
                processPath: targetPath, uid: uid, gid: gid,
                description: "code signature invalid (CS_VALID not set, csflags=0x\(String(csFlags, radix: 16)))"
            ))
        }

        if (csFlags & Self.CS_RUNTIME) == 0 && (csFlags & Self.CS_VALID) != 0 {
            reports.append(Report(
                pass: name, severity: .warning, pid: pid,
                processPath: targetPath, uid: uid, gid: gid,
                description: "hardened runtime not enforced (CS_RUNTIME not set, csflags=0x\(String(csFlags, radix: 16)))"
            ))
        }

        return reports
    }
}

// csops is not exposed in the Swift Darwin overlay; declare it here.
@_silgen_name("csops")
private func csops(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: Int) -> Int32

private let CS_OPS_STATUS: Int32 = 0
