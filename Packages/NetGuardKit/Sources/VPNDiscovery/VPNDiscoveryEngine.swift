import Foundation
import NetGuardCore
import InterfaceManager

public protocol SystemEnvironmentProbe: Sendable {
    func installedApplications() -> [String]
    func runningProcesses() -> [RunningProcessSummary]
    func systemVPNServices() -> [SystemVPNServiceSummary]
    func listeningSockets() -> [LocalListeningSocket]
}

public struct LiveSystemEnvironmentProbe: SystemEnvironmentProbe, Sendable {
    public init() {}

    public func installedApplications() -> [String] {
        let fm = FileManager.default
        let dirs = ["/Applications", (NSHomeDirectory() as NSString).appendingPathComponent("Applications")]
        var paths: [String] = []
        for dir in dirs {
            guard let items = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for item in items where item.hasSuffix(".app") {
                paths.append((dir as NSString).appendingPathComponent(item))
            }
        }
        return paths
    }

    public func runningProcesses() -> [RunningProcessSummary] {
        guard let output = runReadOnlyCommand("/bin/ps", arguments: ["-axo", "pid=,comm=,args="]) else {
            return []
        }
        var results: [RunningProcessSummary] = []
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
            guard parts.count >= 2, let pid = Int32(parts[0]) else { continue }
            let comm = URL(fileURLWithPath: String(parts[1])).lastPathComponent
            let args = parts.count == 3 ? String(parts[2]) : String(parts[1])
            results.append(RunningProcessSummary(pid: pid, executableName: comm, fullCommand: args))
        }
        return results
    }

    public func systemVPNServices() -> [SystemVPNServiceSummary] {
        guard let output = runReadOnlyCommand("/usr/sbin/scutil", arguments: ["--nc", "list"]) else {
            return []
        }
        var services: [SystemVPNServiceSummary] = []
        for line in output.split(separator: "\n") {
            let str = String(line)
            guard str.contains("VPN") else { continue }
            let isConnected = str.contains("(Connected)")
            let tokens = str.split(separator: " ", omittingEmptySubsequences: true)
            let uuid = tokens.first(where: { $0.count == 36 && $0.contains("-") }).map(String.init) ?? UUID().uuidString
            let name = extractQuoted(from: str) ?? "VPN Service"
            let bundleID = extractBracketBundleID(from: str)
            services.append(SystemVPNServiceSummary(
                serviceID: uuid,
                name: name,
                bundleID: bundleID,
                isConnected: isConnected
            ))
        }
        return services
    }

    public func listeningSockets() -> [LocalListeningSocket] {
        guard let output = runReadOnlyCommand("/usr/sbin/lsof", arguments: ["-nP", "-iTCP", "-sTCP:LISTEN"]) else {
            return []
        }
        var sockets: [LocalListeningSocket] = []
        for line in output.split(separator: "\n").dropFirst() {
            let cols = line.split(omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
            guard cols.count >= 9, let pid = Int32(cols[1]) else { continue }
            let procName = String(cols[0])
            let addrCol = String(cols[8])
            if let portStr = addrCol.split(separator: ":").last, let port = UInt16(portStr) {
                sockets.append(LocalListeningSocket(pid: pid, processName: procName, port: port))
            }
        }
        return sockets
    }

    private func runReadOnlyCommand(_ launchPath: String, arguments: [String]) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return String(data: data, encoding: .utf8)
        } catch {
            return nil
        }
    }

    private func extractQuoted(from line: String) -> String? {
        guard let first = line.firstIndex(of: "\""),
              let second = line[line.index(after: first)...].firstIndex(of: "\"") else {
            return nil
        }
        return String(line[line.index(after: first)..<second])
    }

    private func extractBracketBundleID(from line: String) -> String? {
        guard let start = line.range(of: "[VPN:")?.upperBound,
              let end = line[start...].firstIndex(of: "]") else {
            return nil
        }
        return String(line[start..<end])
    }
}

/// Discovers installed and active VPN clients, resolves conflicts, and surfaces unverified tunnels safely.
public actor VPNDiscoveryEngine {
    private let interfaceManager: InterfaceManager
    private let probe: any SystemEnvironmentProbe
    private let adapters: [any VPNProviderAdapter]
    private var trustedProviderIDs: Set<String> = []
    private var manualProviders: [VPNProviderInfo] = []
    private var lastKnownProviders: [String: VPNProviderInfo] = [:]

    public init(
        interfaceManager: InterfaceManager,
        probe: any SystemEnvironmentProbe = LiveSystemEnvironmentProbe(),
        adapters: [any VPNProviderAdapter] = [
            AmneziaAdapter(),
            HappAdapter(),
            WireGuardAdapter(),
            OpenVPNAdapter(),
            GenericTunnelAdapter(),
            ManualProviderAdapter()
        ]
    ) {
        self.interfaceManager = interfaceManager
        self.probe = probe
        self.adapters = adapters
    }

    public func updateConfiguration(trustedProviderIDs: Set<String>, manualProviders: [VPNProviderInfo]) {
        self.trustedProviderIDs = trustedProviderIDs
        self.manualProviders = manualProviders
    }

    @discardableResult
    public func discoverProviders() async -> [VPNProviderInfo] {
        let interfaces = await interfaceManager.refreshNow()
        let context = VPNDiscoveryContext(
            installedAppPaths: probe.installedApplications(),
            runningProcesses: probe.runningProcesses(),
            systemVPNServices: probe.systemVPNServices(),
            interfaces: interfaces,
            listeningSockets: probe.listeningSockets(),
            trustedProviderIDs: trustedProviderIDs,
            manualProviders: manualProviders
        )

        var discovered: [VPNProviderInfo] = []
        for adapter in adapters {
            discovered.append(contentsOf: adapter.discover(in: context))
        }

        // Conflict detection: if multiple providers claim the same utun interface, mark both ambiguous.
        var claimsByInterface: [String: [Int]] = [:]
        for (idx, provider) in discovered.enumerated() {
            if let iface = provider.interfaceName, provider.connectionStatus == .connected {
                claimsByInterface[iface, default: []].append(idx)
            }
        }
        for (iface, indices) in claimsByInterface where indices.count > 1 {
            for idx in indices {
                discovered[idx].verificationStatus = .ambiguous
                discovered[idx].verificationEvidence.append("Conflict: multiple providers claim \(iface)")
            }
        }

        // Surface any active routed utun interface that no verified provider claimed as an Unverified Unknown Tunnel.
        let claimedInterfaces = Set(discovered.compactMap(\.interfaceName))
        for tunnel in context.activeTunnels where !claimedInterfaces.contains(tunnel.name) {
            let unknownID = "unverified-\(tunnel.name)"
            discovered.append(VPNProviderInfo(
                id: unknownID,
                name: "Unknown Tunnel (\(tunnel.name))",
                isInstalled: false,
                isAppRunning: false,
                connectionStatus: .connected,
                interfaceName: tunnel.name,
                interfaceIndex: tunnel.index,
                tunnelMode: .utun,
                vpnProtocol: "Unknown",
                ipv4Address: tunnel.ipv4Addresses.first,
                ipv6Address: tunnel.ipv6Addresses.first(where: { !$0.hasPrefix("fe80:") }),
                routeReachable: tunnel.hasRoute,
                verificationStatus: .unverified,
                verificationEvidence: ["Active utun interface with no verified VPN owner; never trusted automatically"],
                isTrusted: false,
                isManual: false,
                epoch: tunnel.epoch
            ))
        }

        var map: [String: VPNProviderInfo] = [:]
        for provider in discovered {
            map[provider.id] = provider
        }
        lastKnownProviders = map
        return discovered.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    public func cachedProviders() -> [VPNProviderInfo] {
        lastKnownProviders.values.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    public func provider(id: String) -> VPNProviderInfo? {
        lastKnownProviders[id]
    }
}
