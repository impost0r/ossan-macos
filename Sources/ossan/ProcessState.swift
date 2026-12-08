import Foundation

/// Thread-safe per-process state storage, equivalent to eBPF maps.
/// Passes use this to accrue context across multiple events for the same process/thread.
final class ProcessState: @unchecked Sendable {
    private let lock = NSLock()

    /// Tracks recent file access patterns per (pid, path) for TOCTOU detection.
    /// Key: pid, Value: dictionary of path -> last access timestamp.
    private var recentAccesses: [pid_t: [String: Date]] = [:]

    /// Tracks mmap regions per pid for overlap detection.
    private var mmapRegions: [pid_t: [(addr: UInt64, size: UInt64)]] = [:]

    // MARK: - Recent accesses (for TOCTOU-like patterns)

    func recordAccess(pid: pid_t, path: String) {
        lock.lock()
        defer { lock.unlock() }
        if recentAccesses[pid] == nil {
            recentAccesses[pid] = [:]
        }
        recentAccesses[pid]![path] = Date()
    }

    /// Returns the time of the last access to the given path by the given pid,
    /// if it occurred within the given window.
    func lastAccess(pid: pid_t, path: String, within window: TimeInterval = 1.0) -> Date? {
        lock.lock()
        defer { lock.unlock() }
        guard let ts = recentAccesses[pid]?[path] else { return nil }
        if Date().timeIntervalSince(ts) <= window {
            return ts
        }
        recentAccesses[pid]?.removeValue(forKey: path)
        return nil
    }

    // MARK: - Mmap tracking

    func recordMmap(pid: pid_t, addr: UInt64, size: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        if mmapRegions[pid] == nil {
            mmapRegions[pid] = []
        }
        mmapRegions[pid]!.append((addr: addr, size: size))
    }

    func overlappingMmaps(pid: pid_t, addr: UInt64, size: UInt64) -> [(addr: UInt64, size: UInt64)] {
        lock.lock()
        defer { lock.unlock() }
        guard let regions = mmapRegions[pid] else { return [] }
        return regions.filter { existing in
            let existingEnd = existing.addr &+ existing.size
            let newEnd = addr &+ size
            return addr < existingEnd && existing.addr < newEnd
        }
    }

    // MARK: - Cleanup

    func removeProcess(_ pid: pid_t) {
        lock.lock()
        defer { lock.unlock() }
        recentAccesses.removeValue(forKey: pid)
        mmapRegions.removeValue(forKey: pid)
    }
}
