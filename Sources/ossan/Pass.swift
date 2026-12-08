import EndpointSecurity

/// A detection pass that monitors specific ES events and emits reports
/// when suspicious behavior is inferred.
protocol Pass {
    /// Human-readable name of this pass (used in report output).
    var name: String { get }

    /// The set of ES event types this pass needs to receive.
    var requiredEvents: [es_event_type_t] { get }

    /// Whether this pass does expensive work (task_for_pid, disk I/O).
    /// Expensive passes receive an EventSnapshot on a background queue
    /// instead of an es_message_t on the ES dispatch queue.
    var isExpensive: Bool { get }

    /// Handle an ES message directly. Used by lightweight passes.
    func handle(message: es_message_t, state: ProcessState) -> [Report]

    /// Handle an extracted snapshot. Used by expensive passes on a background queue.
    func handle(snapshot: EventSnapshot, state: ProcessState) -> [Report]
}

extension Pass {
    var isExpensive: Bool { false }
    func handle(message: es_message_t, state: ProcessState) -> [Report] { [] }
    func handle(snapshot: EventSnapshot, state: ProcessState) -> [Report] { [] }
}

// MARK: - Helpers for extracting common fields from ES messages

extension es_message_t {
    /// The responsible process's pid.
    var processPid: pid_t {
        process.pointee.audit_token.val.0 != 0
            ? pid_t(audit_token_to_pid(process.pointee.audit_token))
            : process.pointee.ppid
    }

    /// The responsible process's executable path.
    var processPath: String {
        let exec = process.pointee.executable.pointee.path
        return esStringToSwift(exec)
    }

    /// The responsible process's effective UID.
    var processUID: uid_t {
        audit_token_to_euid(process.pointee.audit_token)
    }

    /// The responsible process's effective GID.
    var processGID: gid_t {
        audit_token_to_egid(process.pointee.audit_token)
    }
}

/// Convert an es_string_token_t to a Swift String.
func esStringToSwift(_ token: es_string_token_t) -> String {
    if token.length > 0, let data = token.data {
        return String(cString: data)
    }
    return ""
}


// MARK: - task_for_pid safety

/// Paths where calling task_for_pid is pointless (will fail or destabilise)
/// or the process is a known-good system daemon.
private let taskForPidSkipPrefixes: [String] = [
    "/usr/libexec/",
    "/usr/sbin/",
    "/usr/bin/",
    "/sbin/",
    "/bin/",
    "/System/",
    "/Library/Apple/",
    "/kernel",
]

/// Returns true if task_for_pid should be skipped for this process.
func shouldSkipTaskForPid(path: String) -> Bool {
    for prefix in taskForPidSkipPrefixes {
        if path.hasPrefix(prefix) { return true }
    }
    return false
}