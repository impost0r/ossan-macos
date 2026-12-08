import Foundation

/// A single defect inference report emitted by a pass.
struct Report {
    let pass: String
    let severity: Severity
    let pid: pid_t
    let processPath: String
    let uid: uid_t
    let gid: gid_t
    let description: String
    let filePath: String?
    let timestamp: Date

    init(
        pass: String,
        severity: Severity,
        pid: pid_t,
        processPath: String,
        uid: uid_t,
        gid: gid_t,
        description: String,
        filePath: String? = nil
    ) {
        self.pass = pass
        self.severity = severity
        self.pid = pid
        self.processPath = processPath
        self.uid = uid
        self.gid = gid
        self.description = description
        self.filePath = filePath
        self.timestamp = Date()
    }

    /// Format matching OS-SANITIZER's report style:
    /// [WARN ossan] process (pid: 123), acting as user:group, description
    func formatted() -> String {
        let userName = userName(for: uid)
        let groupName = groupName(for: gid)
        let ts = Self.dateFormatter.string(from: timestamp)
        var line = "[\(severity.coloredTag) ossan-macos/\(pass)] "
        line += "\(processPath) (pid: \(pid)), "
        line += "acting as \(userName):\(groupName), "
        line += description
        if let fp = filePath {
            line += " [\(fp)]"
        }
        line += " @ \(ts)"
        return line
    }

    private func userName(for uid: uid_t) -> String {
        if let pw = getpwuid(uid) {
            return String(cString: pw.pointee.pw_name)
        }
        return "\(uid)"
    }

    private func groupName(for gid: gid_t) -> String {
        if let gr = getgrgid(gid) {
            return String(cString: gr.pointee.gr_name)
        }
        return "\(gid)"
    }

    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return f
    }()
}
