import Foundation

/// Severity level for defect inference reports, ordered by ascending severity.
enum Severity: String, Comparable, CaseIterable, CustomStringConvertible {
    case info
    case warning
    case error

    var description: String { rawValue }

    private var ordinal: Int {
        switch self {
        case .info: return 0
        case .warning: return 1
        case .error: return 2
        }
    }

    static func < (lhs: Severity, rhs: Severity) -> Bool {
        lhs.ordinal < rhs.ordinal
    }

    /// ANSI-colored tag for terminal output.
    var coloredTag: String {
        switch self {
        case .info:    return "\u{1B}[36mINFO\u{1B}[0m"
        case .warning: return "\u{1B}[33mWARN\u{1B}[0m"
        case .error:   return "\u{1B}[31mERROR\u{1B}[0m"
        }
    }
}
