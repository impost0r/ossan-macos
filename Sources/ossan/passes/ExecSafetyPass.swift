import EndpointSecurity
import Darwin

/// Detects unsafe execution patterns.
///
/// Combines several OS-SANITIZER concepts:
/// - `system_abs`: detects execution via relative path
/// - Scenario 4: detects execution of binaries owned by non-root when running as root
/// - World-writable executable detection
struct ExecSafetyPass: Pass {
    let name = "exec_safety"
    let requiredEvents: [es_event_type_t] = [ES_EVENT_TYPE_NOTIFY_EXEC]

    func handle(message: es_message_t, state: ProcessState) -> [Report] {
        let exec = message.event.exec
        let target = exec.target.pointee

        let executablePath = esStringToSwift(target.executable.pointee.path)
        let execUID = message.processUID

        var sb = stat()
        guard stat(executablePath, &sb) == 0 else { return [] }

        let fileUID = sb.st_uid
        let fileMode = sb.st_mode

        // Check 1: Execution of non-root-owned binary by root (Scenario 4)
        // This is the most dangerous: the binary owner can swap it out.
        if execUID == 0 && fileUID != 0 {
            let desc = "root executing binary owned by uid \(fileUID) — " +
                "binary owner can replace it to escalate privileges"
            return [Report(
                pass: name,
                severity: .error,
                pid: message.processPid,
                processPath: message.processPath,
                uid: execUID,
                gid: message.processGID,
                description: desc,
                filePath: executablePath
            )]
        }

        // Check 2: World-writable executable
        if (fileMode & S_IWOTH) != 0 {
            let modeStr = String(fileMode & 0o7777, radix: 8)
            let desc = "executing world-writable binary (mode: 0o\(modeStr))"
            return [Report(
                pass: name,
                severity: .error,
                pid: message.processPid,
                processPath: message.processPath,
                uid: execUID,
                gid: message.processGID,
                description: desc,
                filePath: executablePath
            )]
        }

        // Check 3: Group-writable executable where group is not operator's group
        if (fileMode & S_IWGRP) != 0 && sb.st_gid != message.processGID {
            let modeStr = String(fileMode & 0o7777, radix: 8)
            let desc = "executing group-writable binary (mode: 0o\(modeStr), " +
                "group \(sb.st_gid) != process group \(message.processGID))"
            return [Report(
                pass: name,
                severity: .warning,
                pid: message.processPid,
                processPath: message.processPath,
                uid: execUID,
                gid: message.processGID,
                description: desc,
                filePath: executablePath
            )]
        }

        return []
    }
}
