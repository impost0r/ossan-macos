import EndpointSecurity
import Foundation

/// Lightweight copy of the data from an ES message that can be passed
/// across queues without retaining the ES message itself.
///
/// The ES subsystem kills clients that accumulate too many retained messages.
/// By extracting what we need into this value type and releasing the message
/// immediately, we avoid backpressure kills during event bursts.
struct EventSnapshot {
    let eventType: es_event_type_t
    let pid: pid_t
    let processPath: String
    let uid: uid_t
    let gid: gid_t

    /// For EXEC events: the target process info (may differ from the responsible process).
    let targetPid: pid_t?
    let targetPath: String?

    /// For EXEC events: environment variables (copied out of the ES message).
    let environment: [String]

    /// For MMAP events.
    let mmapProtection: Int32
    let mmapFlags: Int32

    init(message: es_message_t) {
        self.eventType = message.event_type
        self.pid = message.processPid
        self.processPath = message.processPath
        self.uid = message.processUID
        self.gid = message.processGID
        self.mmapProtection = 0
        self.mmapFlags = 0

        if message.event_type == ES_EVENT_TYPE_NOTIFY_EXEC {
            var exec = message.event.exec
            let target = exec.target.pointee
            self.targetPid = audit_token_to_pid(target.audit_token)
            self.targetPath = esStringToSwift(target.executable.pointee.path)

            var envVars: [String] = []
            let envCount = es_exec_env_count(&exec)
            for i in 0..<envCount {
                let token = es_exec_env(&exec, i)
                envVars.append(esStringToSwift(token))
            }
            self.environment = envVars
        } else {
            self.targetPid = nil
            self.targetPath = nil
            self.environment = []
        }
    }

    init(message: es_message_t, mmap: es_event_mmap_t) {
        self.eventType = message.event_type
        self.pid = message.processPid
        self.processPath = message.processPath
        self.uid = message.processUID
        self.gid = message.processGID
        self.targetPid = nil
        self.targetPath = nil
        self.environment = []
        self.mmapProtection = mmap.protection
        self.mmapFlags = mmap.flags
    }
}
