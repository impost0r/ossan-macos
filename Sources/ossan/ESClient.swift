import EndpointSecurity
import Foundation

/// Manages the Endpoint Security client lifecycle and dispatches events to passes.
final class ESClient {
    private var client: OpaquePointer?
    private let passes: [Pass]
    private let state: ProcessState
    private let minimumSeverity: Severity
    private let excludedProcessPaths: Set<String>
    private let queue = DispatchQueue(label: "com.ossan.es-dispatch", qos: .userInitiated, attributes: .concurrent)
    private let bgQueue = DispatchQueue(label: "com.ossan.es-background", qos: .utility, attributes: .concurrent)

    init(
        passes: [Pass],
        state: ProcessState,
        minimumSeverity: Severity = .info,
        excludedProcessPaths: Set<String> = []
    ) {
        self.passes = passes
        self.state = state
        self.minimumSeverity = minimumSeverity
        self.excludedProcessPaths = excludedProcessPaths
    }

    deinit {
        stop()
    }

    /// Start the ES client and subscribe to events required by all registered passes.
    func start() throws {
        var newClient: OpaquePointer?

        let result = es_new_client(&newClient) { [weak self] _, message in
            guard let self else { return }
            // Retain the message for async dispatch
            es_retain_message(message)
            self.queue.async {
                self.dispatchMessage(message)
                es_release_message(message)
            }
        }

        switch result {
        case ES_NEW_CLIENT_RESULT_SUCCESS:
            break
        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
            throw ESClientError.notEntitled
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
            throw ESClientError.notPermitted
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
            throw ESClientError.notPrivileged
        case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
            throw ESClientError.tooManyClients
        case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT:
            throw ESClientError.invalidArgument
        case ES_NEW_CLIENT_RESULT_ERR_INTERNAL:
            throw ESClientError.internalError
        default:
            throw ESClientError.unknown(result.rawValue)
        }

        client = newClient

        // Collect unique event types from all passes
        var eventSet = Set<es_event_type_t>()
        for pass in passes {
            for event in pass.requiredEvents {
                eventSet.insert(event)
            }
        }
        // Always subscribe to EXIT for cleanup
        eventSet.insert(ES_EVENT_TYPE_NOTIFY_EXIT)

        let events = Array(eventSet)
        let subResult = events.withUnsafeBufferPointer { buf in
            es_subscribe(newClient!, buf.baseAddress!, UInt32(buf.count))
        }

        if subResult != ES_RETURN_SUCCESS {
            es_delete_client(newClient)
            client = nil
            throw ESClientError.subscriptionFailed
        }

        // Mute our own process to avoid feedback loops
        var token = audit_token_t()
        withUnsafeMutablePointer(to: &token) { tokenPtr in
            var size = UInt32(MemoryLayout<audit_token_t>.size / MemoryLayout<Int32>.size)
            let kr = task_info(
                mach_task_self_,
                task_flavor_t(TASK_AUDIT_TOKEN),
                tokenPtr.withMemoryRebound(to: Int32.self, capacity: Int(size)) { $0 },
                &size
            )
            if kr == KERN_SUCCESS {
                _ = es_mute_process(newClient!, tokenPtr)
            }
        }

        // Mute processes that destabilise the ES client when inspected.
        _ = es_mute_path(newClient!, "/System/Library/PrivateFrameworks/CoreAnalytics.framework/", ES_MUTE_PATH_TYPE_PREFIX)
        _ = es_mute_path(newClient!, "/System/Library/PrivateFrameworks/EcosystemAnalytics.framework/", ES_MUTE_PATH_TYPE_PREFIX)

        let count = eventSet.count
        log("ES client started, subscribed to \(count) event type(s)")
        log("Registered passes: \(passes.map(\.name).joined(separator: ", "))")
    }

    /// Stop the ES client and release resources.
    func stop() {
        if let c = client {
            es_unsubscribe_all(c)
            es_delete_client(c)
            client = nil
            log("ES client stopped")
        }
    }

    // MARK: - Private

    private func dispatchMessage(_ message: UnsafePointer<es_message_t>) {
        let msg = message.pointee

        // Clean up state on process exit
        if msg.event_type == ES_EVENT_TYPE_NOTIFY_EXIT {
            state.removeProcess(msg.processPid)
            return
        }

        let procPath = msg.processPath
        if excludedProcessPaths.contains(procPath) {
            return
        }

        // Snapshot data for expensive passes before releasing the message.
        // This avoids retaining ES messages on the background queue,
        // which causes the ES subsystem to kill us during event bursts.
        var snapshot: EventSnapshot?

        for pass in passes {
            guard pass.requiredEvents.contains(msg.event_type) else { continue }
            if pass.isExpensive {
                if snapshot == nil {
                    snapshot = EventSnapshot(message: msg)
                }
                let snap = snapshot!
                bgQueue.async { [self] in
                    for report in pass.handle(snapshot: snap, state: self.state) {
                        if report.severity >= self.minimumSeverity {
                            self.emit(report)
                        }
                    }
                }
            } else {
                for report in pass.handle(message: msg, state: state) {
                    if report.severity >= minimumSeverity {
                        emit(report)
                    }
                }
            }
        }
    }

    private let outputLock = NSLock()

    private func emit(_ report: Report) {
        let line = report.formatted()
        outputLock.lock()
        fputs(line + "\n", stderr)
        outputLock.unlock()
    }

    private func log(_ message: String) {
        fputs("[ossan] \(message)\n", stderr)
    }
}

// MARK: - Errors

enum ESClientError: Error, CustomStringConvertible {
    case notEntitled
    case notPermitted
    case notPrivileged
    case tooManyClients
    case invalidArgument
    case internalError
    case subscriptionFailed
    case unknown(UInt32)

    var description: String {
        switch self {
        case .notEntitled:
            return """
                ES client creation failed: missing entitlement.
                The binary must be signed with com.apple.developer.endpoint-security.client entitlement.
                For development, disable SIP and sign with: \
                codesign --force --sign - --entitlements entitlements.plist .build/debug/ossan
                """
        case .notPermitted:
            return """
                ES client creation failed: not permitted.
                Grant Full Disk Access to this binary in System Settings > Privacy & Security.
                """
        case .notPrivileged:
            return "ES client creation failed: must run as root (sudo)."
        case .tooManyClients:
            return "ES client creation failed: too many ES clients active on this system."
        case .invalidArgument:
            return "ES client creation failed: invalid argument."
        case .internalError:
            return "ES client creation failed: internal error."
        case .subscriptionFailed:
            return "ES event subscription failed."
        case .unknown(let code):
            return "ES client creation failed: unknown error (code: \(code))."
        }
    }
}

// MARK: - es_event_type_t conformances

extension es_event_type_t: @retroactive Hashable {
    public func hash(into hasher: inout Hasher) {
        hasher.combine(rawValue)
    }
}
