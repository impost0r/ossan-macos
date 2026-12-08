import ArgumentParser
import Foundation

@main
struct OssanCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "ossan",
        abstract: "OS-SANITIZER for macOS — dynamic defect inference via Endpoint Security",
        discussion: """
            Monitors system-wide runtime events using Apple's Endpoint Security framework \
            to infer the presence of latent defects in running applications. \
            Inspired by the OS-SANITIZER research (Crump et al., USENIX Security 2026).

            Requires:
              - com.apple.developer.endpoint-security.client entitlement
              - Full Disk Access
              - Root privileges (sudo)
            """,
        version: "0.1.0"
    )

    @Option(name: .long, help: "Minimum severity to report: info, warning, error")
    var severity: String = "info"

    @Option(name: .long, help: "Comma-separated list of passes to enable (default: all)")
    var passes: String?

    @Option(name: .long, help: "Comma-separated process paths to exclude from monitoring")
    var excludeProcess: String?

    mutating func run() throws {
        guard let minSeverity = Severity(rawValue: severity) else {
            throw ValidationError("Invalid severity: '\(severity)'. Use: info, warning, error")
        }

        let allPasses: [Pass] = [
            RWXMemPass(),
            FixedMmapPass(),
            MemRegionsPass(),
            InterceptPathPass(),
            ExecSafetyPass(),
            DylibHijackPass(),
            EnvAuditPass(),
            ThreadInjectPass(),
            ProcFlagsPass(),
            CodeIntegrityPass(),
            FdLeakPass(),
            MachPortsPass(),
        ]

        let enabledPasses: [Pass]
        if let passFilter = passes {
            let names = Set(passFilter.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) })
            enabledPasses = allPasses.filter { names.contains($0.name) }
            if enabledPasses.isEmpty {
                let available = allPasses.map(\.name).joined(separator: ", ")
                throw ValidationError("No matching passes. Available: \(available)")
            }
        } else {
            enabledPasses = allPasses
        }

        let excludedPaths: Set<String>
        if let excl = excludeProcess {
            excludedPaths = Set(excl.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) })
        } else {
            excludedPaths = []
        }

        let state = ProcessState()
        let client = ESClient(
            passes: enabledPasses,
            state: state,
            minimumSeverity: minSeverity,
            excludedProcessPaths: excludedPaths
        )

        // Install signal handlers for clean shutdown
        let sigSources = installSignalHandlers { [client] in
            fputs("\n[ossan] Shutting down...\n", stderr)
            client.stop()
            OssanCommand.exit()
        }

        fputs("""
            [ossan] OS-SANITIZER for macOS v0.1.0
            [ossan] Minimum severity: \(minSeverity)
            [ossan] Active passes: \(enabledPasses.map(\.name).joined(separator: ", "))
            [ossan] Excluded processes: \(excludedPaths.isEmpty ? "(none)" : excludedPaths.joined(separator: ", "))
            [ossan] Starting ES client...\n
            """, stderr)

        do {
            try client.start()
        } catch {
            fputs("[ossan] FATAL: \(error)\n", stderr)
            throw ExitCode.failure
        }

        fputs("[ossan] Monitoring active. Press Ctrl+C to stop.\n", stderr)

        // Keep the main thread alive — dispatchMain() never returns.
        // sigSources must remain referenced until then.
        withExtendedLifetime(sigSources) {
            dispatchMain()
        }
    }
}

// MARK: - Signal Handling

private func installSignalHandlers(_ handler: @escaping () -> Void) -> [DispatchSourceSignal] {
    var sources: [DispatchSourceSignal] = []

    for sig in [SIGINT, SIGTERM] {
        signal(sig, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
        source.setEventHandler(handler: handler)
        source.resume()
        sources.append(source)
    }

    return sources
}
