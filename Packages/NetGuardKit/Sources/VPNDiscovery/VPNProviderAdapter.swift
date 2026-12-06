import Foundation
import NetGuardCore
import InterfaceManager

public struct RunningProcessSummary: Codable, Sendable, Equatable {
    public let pid: Int32
    public let executableName: String
    public let fullCommand: String

    public init(pid: Int32, executableName: String, fullCommand: String) {
        self.pid = pid
        self.executableName = executableName
        self.fullCommand = fullCommand
    }
}

public struct SystemVPNServiceSummary: Codable, Sendable, Equatable {
    public let serviceID: String
    public let name: String
    public let bundleID: String?
    public let isConnected: Bool

    public init(serviceID: String, name: String, bundleID: String?, isConnected: Bool) {
        self.serviceID = serviceID
        self.name = name
        self.bundleID = bundleID
        self.isConnected = isConnected
    }
}

public struct LocalListeningSocket: Codable, Sendable, Equatable {
    public let pid: Int32
    public let processName: String
    public let port: UInt16

    public init(pid: Int32, processName: String, port: UInt16) {
        self.pid = pid
        self.processName = processName
        self.port = port
    }
}

public struct VPNDiscoveryContext: Sendable {
    public let installedAppPaths: [String]
    public let runningProcesses: [RunningProcessSummary]
    public let systemVPNServices: [SystemVPNServiceSummary]
    public let interfaces: [NetworkInterfaceInfo]
    public let listeningSockets: [LocalListeningSocket]
    public let trustedProviderIDs: Set<String>
    public let manualProviders: [VPNProviderInfo]

    public init(
        installedAppPaths: [String],
        runningProcesses: [RunningProcessSummary],
        systemVPNServices: [SystemVPNServiceSummary],
        interfaces: [NetworkInterfaceInfo],
        listeningSockets: [LocalListeningSocket],
        trustedProviderIDs: Set<String>,
        manualProviders: [VPNProviderInfo]
    ) {
        self.installedAppPaths = installedAppPaths
        self.runningProcesses = runningProcesses
        self.systemVPNServices = systemVPNServices
        self.interfaces = interfaces
        self.listeningSockets = listeningSockets
        self.trustedProviderIDs = trustedProviderIDs
        self.manualProviders = manualProviders
    }

    public var activeTunnels: [NetworkInterfaceInfo] {
        interfaces.filter { $0.type == .vpnTunnel && $0.isActive && $0.hasNonLinkLocalAddress }
    }
}

public protocol VPNProviderAdapter: Sendable {
    var adapterID: String { get }
    func discover(in context: VPNDiscoveryContext) -> [VPNProviderInfo]
}

// MARK: - AmneziaVPN / AmneziaWG Adapter

public struct AmneziaAdapter: VPNProviderAdapter {
    public let adapterID = "amnezia"
    public init() {}

    public func discover(in context: VPNDiscoveryContext) -> [VPNProviderInfo] {
        let appPath = context.installedAppPaths.first { path in
            let name = URL(fileURLWithPath: path).lastPathComponent.lowercased()
            return name.contains("amnezia")
        }
        let wgProc = context.runningProcesses.first {
            let cmd = $0.fullCommand.lowercased()
            return cmd.contains("amneziawg-go") || cmd.contains("amneziavpn-service") || cmd.contains("amnezia")
        }
        let uiProc = context.runningProcesses.first {
            $0.executableName.lowercased() == "amneziavpn"
        }

        let isInstalled = appPath != nil || wgProc != nil
        guard isInstalled else { return [] }

        let tunnelProcessRunning = context.runningProcesses.contains {
            $0.fullCommand.lowercased().contains("amneziawg-go") ||
            $0.fullCommand.lowercased().contains("amnezia-openvpn")
        }

        var matchedInterface: NetworkInterfaceInfo?
        var evidence: [String] = []
        var verification: VPNVerificationStatus = .disconnected
        var status: VPNConnectionStatus = .disconnected

        if let appPath {
            evidence.append("Installed at \(appPath)")
        }
        if tunnelProcessRunning {
            evidence.append("Active Amnezia tunnel daemon detected")
            // Try to match explicit utun arg in command line first
            let cmdUtun = extractUtunName(from: context.runningProcesses.map(\.fullCommand))
            if let cmdUtun, let iface = context.activeTunnels.first(where: { $0.name == cmdUtun }) {
                matchedInterface = iface
                verification = .verified
                status = .connected
                evidence.append("Matched command-line interface \(iface.name)")
            } else if context.activeTunnels.count == 1, let soleTunnel = context.activeTunnels.first {
                matchedInterface = soleTunnel
                verification = .verified
                status = .connected
                evidence.append("Correlated sole active routed utun \(soleTunnel.name) with active amneziawg-go daemon")
            } else if context.activeTunnels.count > 1 {
                // Multiple active tunnels and no explicit utun argument — mark ambiguous (fail-closed!)
                verification = .ambiguous
                status = .connected
                evidence.append("Multiple active utun interfaces present without deterministic owner mapping")
            }
        }

        let providerID = "amnezia"
        return [
            VPNProviderInfo(
                id: providerID,
                name: "AmneziaVPN",
                bundleID: "com.yourcompany.AmneziaVPN",
                appPath: appPath,
                isInstalled: true,
                isAppRunning: uiProc != nil || tunnelProcessRunning,
                connectionStatus: status,
                interfaceName: matchedInterface?.name,
                interfaceIndex: matchedInterface?.index,
                tunnelMode: matchedInterface != nil ? .utun : .unknown,
                vpnProtocol: "AmneziaWG",
                ipv4Address: matchedInterface?.ipv4Addresses.first,
                ipv6Address: matchedInterface?.ipv6Addresses.first(where: { !$0.hasPrefix("fe80:") }),
                routeReachable: matchedInterface?.hasRoute ?? false,
                verificationStatus: verification,
                verificationEvidence: evidence,
                isTrusted: context.trustedProviderIDs.contains(providerID),
                isManual: false,
                epoch: matchedInterface?.epoch
            )
        ]
    }

    private func extractUtunName(from commands: [String]) -> String? {
        for cmd in commands where cmd.lowercased().contains("amnezia") {
            let tokens = cmd.split(separator: " ")
            if let utun = tokens.first(where: { $0.hasPrefix("utun") }) {
                return String(utun)
            }
        }
        return nil
    }
}

// MARK: - Happ Adapter (TUN & Local Proxy Modes)

public struct HappAdapter: VPNProviderAdapter {
    public let adapterID = "happ"
    public init() {}

    public func discover(in context: VPNDiscoveryContext) -> [VPNProviderInfo] {
        let appPath = context.installedAppPaths.first {
            URL(fileURLWithPath: $0).lastPathComponent.lowercased() == "happ.app"
        }
        let scService = context.systemVPNServices.first {
            ($0.bundleID?.lowercased().contains("su.ffg.happ") == true) ||
            $0.name.lowercased().contains("happ")
        }
        let running = context.runningProcesses.contains {
            $0.executableName.lowercased() == "happ" || $0.fullCommand.lowercased().contains("happ.app")
        }
        guard appPath != nil || scService != nil || running else { return [] }

        let happSockets = context.listeningSockets.filter {
            $0.processName.lowercased().contains("happ") || $0.processName.lowercased().contains("tunnel")
        }
        let localSocksPort = happSockets.first(where: { $0.port == 1080 || $0.port == 10808 || $0.port == 2080 })?.port
            ?? happSockets.first?.port
        let localHTTPPort = happSockets.first(where: { $0.port == 8080 || $0.port == 10809 || $0.port == 7890 })?.port

        var status: VPNConnectionStatus = .disconnected
        var verification: VPNVerificationStatus = .disconnected
        var tunnelMode: VPNTunnelMode = .unknown
        var matchedInterface: NetworkInterfaceInfo?
        var evidence: [String] = []

        if let appPath { evidence.append("Installed at \(appPath)") }
        if let scService {
            evidence.append("SystemConfiguration VPN service '\(scService.name)' (\(scService.isConnected ? "Connected" : "Disconnected"))")
        }

        if scService?.isConnected == true {
            status = .connected
            tunnelMode = localSocksPort != nil ? .hybrid : .systemExtension
            if context.activeTunnels.count == 1, let sole = context.activeTunnels.first {
                matchedInterface = sole
                verification = .verified
                evidence.append("Correlated active NEPacketTunnelProvider service with \(sole.name)")
            } else if context.activeTunnels.count > 1 {
                verification = .ambiguous
                evidence.append("Multiple active tunnels present; manual verification or single-tunnel correlation needed")
            } else if localSocksPort != nil || localHTTPPort != nil {
                verification = .verified
                tunnelMode = .localProxy
                evidence.append("Happ local proxy active on port \(localSocksPort ?? localHTTPPort ?? 0)")
            } else {
                verification = .unverified
            }
        } else if let port = localSocksPort ?? localHTTPPort {
            status = .connected
            tunnelMode = .localProxy
            verification = .verified
            evidence.append("Happ running in local proxy mode on 127.0.0.1:\(port)")
        }

        let providerID = "happ"
        return [
            VPNProviderInfo(
                id: providerID,
                name: "Happ",
                bundleID: "su.ffg.happ",
                appPath: appPath,
                extensionBundleID: "su.ffg.happ.Tunnel",
                isInstalled: true,
                isAppRunning: running,
                connectionStatus: status,
                interfaceName: matchedInterface?.name,
                interfaceIndex: matchedInterface?.index,
                tunnelMode: tunnelMode,
                vpnProtocol: tunnelMode == .localProxy ? "Local Proxy (VLESS/Xray)" : "Happ Tunnel",
                ipv4Address: matchedInterface?.ipv4Addresses.first,
                ipv6Address: matchedInterface?.ipv6Addresses.first(where: { !$0.hasPrefix("fe80:") }),
                routeReachable: (matchedInterface?.hasRoute ?? false) || localSocksPort != nil || localHTTPPort != nil,
                localSOCKS5Port: localSocksPort,
                localHTTPPort: localHTTPPort,
                verificationStatus: verification,
                verificationEvidence: evidence,
                isTrusted: context.trustedProviderIDs.contains(providerID),
                isManual: false,
                epoch: matchedInterface?.epoch
            )
        ]
    }
}

// MARK: - WireGuard Adapter

public struct WireGuardAdapter: VPNProviderAdapter {
    public let adapterID = "wireguard"
    public init() {}

    public func discover(in context: VPNDiscoveryContext) -> [VPNProviderInfo] {
        let appPath = context.installedAppPaths.first {
            URL(fileURLWithPath: $0).lastPathComponent.lowercased().contains("wireguard")
        }
        let scService = context.systemVPNServices.first {
            ($0.bundleID?.lowercased().contains("wireguard") == true) || $0.name.lowercased().contains("wireguard")
        }
        let procRunning = context.runningProcesses.contains {
            let cmd = $0.fullCommand.lowercased()
            return cmd.contains("wireguard-go") && !cmd.contains("amnezia")
        }
        guard appPath != nil || scService != nil || procRunning else { return [] }

        let connected = (scService?.isConnected == true) || procRunning
        var matched: NetworkInterfaceInfo?
        var verification: VPNVerificationStatus = .disconnected
        if connected {
            if context.activeTunnels.count == 1 {
                matched = context.activeTunnels.first
                verification = .verified
            } else if context.activeTunnels.count > 1 {
                verification = .ambiguous
            } else {
                verification = .unverified
            }
        }

        let id = "wireguard"
        return [
            VPNProviderInfo(
                id: id,
                name: "WireGuard",
                bundleID: "com.wireguard.macos",
                appPath: appPath,
                isInstalled: true,
                isAppRunning: procRunning || scService?.isConnected == true,
                connectionStatus: connected ? .connected : .disconnected,
                interfaceName: matched?.name,
                interfaceIndex: matched?.index,
                tunnelMode: matched != nil ? .utun : .unknown,
                vpnProtocol: "WireGuard",
                ipv4Address: matched?.ipv4Addresses.first,
                ipv6Address: matched?.ipv6Addresses.first(where: { !$0.hasPrefix("fe80:") }),
                routeReachable: matched?.hasRoute ?? false,
                verificationStatus: verification,
                verificationEvidence: connected ? ["WireGuard service/process active"] : ["Installed"],
                isTrusted: context.trustedProviderIDs.contains(id),
                epoch: matched?.epoch
            )
        ]
    }
}

// MARK: - OpenVPN Adapter

public struct OpenVPNAdapter: VPNProviderAdapter {
    public let adapterID = "openvpn"
    public init() {}

    public func discover(in context: VPNDiscoveryContext) -> [VPNProviderInfo] {
        let appPath = context.installedAppPaths.first {
            let lower = URL(fileURLWithPath: $0).lastPathComponent.lowercased()
            return lower.contains("openvpn") || lower.contains("tunnelblick")
        }
        let procRunning = context.runningProcesses.contains {
            let cmd = $0.fullCommand.lowercased()
            return cmd.contains("openvpn") && !cmd.contains("amnezia")
        }
        guard appPath != nil || procRunning else { return [] }

        var matched: NetworkInterfaceInfo?
        var verification: VPNVerificationStatus = .disconnected
        if procRunning {
            if context.activeTunnels.count == 1 {
                matched = context.activeTunnels.first
                verification = .verified
            } else if context.activeTunnels.count > 1 {
                verification = .ambiguous
            }
        }

        let id = "openvpn"
        return [
            VPNProviderInfo(
                id: id,
                name: "OpenVPN",
                bundleID: "org.openvpn.client.app",
                appPath: appPath,
                isInstalled: true,
                isAppRunning: procRunning,
                connectionStatus: procRunning ? .connected : .disconnected,
                interfaceName: matched?.name,
                interfaceIndex: matched?.index,
                tunnelMode: matched != nil ? .utun : .unknown,
                vpnProtocol: "OpenVPN",
                ipv4Address: matched?.ipv4Addresses.first,
                ipv6Address: matched?.ipv6Addresses.first(where: { !$0.hasPrefix("fe80:") }),
                routeReachable: matched?.hasRoute ?? false,
                verificationStatus: verification,
                verificationEvidence: procRunning ? ["OpenVPN daemon active"] : ["Installed"],
                isTrusted: context.trustedProviderIDs.contains(id),
                epoch: matched?.epoch
            )
        ]
    }
}

// MARK: - Generic & Additional Clients Adapter (Tailscale, WARP, ZeroTier, Clash/Mihomo/sing-box/Xray, Unknown utun)

public struct GenericTunnelAdapter: VPNProviderAdapter {
    public let adapterID = "generic"
    public init() {}

    private static let knownClients: [(id: String, name: String, appMatch: String, procMatch: String, proto: String)] = [
        ("tailscale", "Tailscale", "tailscale", "tailscaled", "WireGuard / Tailscale"),
        ("zerotier", "ZeroTier", "zerotier", "zerotier-one", "ZeroTier"),
        ("cloudflare-warp", "Cloudflare WARP", "cloudflare warp", "warp-svc", "WARP / MASQUE"),
        ("clash", "Clash / Mihomo", "clash", "mihomo", "Clash / Mihomo"),
        ("sing-box", "sing-box", "sing-box", "sing-box", "sing-box"),
        ("xray", "Xray", "xray", "xray", "Xray")
    ]

    public func discover(in context: VPNDiscoveryContext) -> [VPNProviderInfo] {
        var found: [VPNProviderInfo] = []
        for client in Self.knownClients {
            let appPath = context.installedAppPaths.first {
                URL(fileURLWithPath: $0).lastPathComponent.lowercased().contains(client.appMatch)
            }
            let running = context.runningProcesses.contains {
                $0.fullCommand.lowercased().contains(client.procMatch)
            }
            guard appPath != nil || running else { continue }

            found.append(VPNProviderInfo(
                id: client.id,
                name: client.name,
                appPath: appPath,
                isInstalled: true,
                isAppRunning: running,
                connectionStatus: running ? .connected : .disconnected,
                tunnelMode: running ? .utun : .unknown,
                vpnProtocol: client.proto,
                routeReachable: false,
                verificationStatus: running ? .unverified : .disconnected,
                verificationEvidence: running ? ["Process detected; interface ownership requires verification"] : ["Installed"],
                isTrusted: context.trustedProviderIDs.contains(client.id)
            ))
        }
        return found
    }
}

// MARK: - Manual Provider Adapter

public struct ManualProviderAdapter: VPNProviderAdapter {
    public let adapterID = "manual"
    public init() {}

    public func discover(in context: VPNDiscoveryContext) -> [VPNProviderInfo] {
        context.manualProviders.map { manual in
            var copy = manual
            copy.isManual = true
            copy.isTrusted = context.trustedProviderIDs.contains(manual.id)
            if let ifaceName = manual.interfaceName,
               let live = context.interfaces.first(where: { $0.name == ifaceName && $0.isActive && $0.hasRoute }) {
                if let expectedEpoch = manual.epoch, !expectedEpoch.matchesIdentity(of: live.epoch) {
                    // Interface reused with a different epoch — invalidate!
                    copy.connectionStatus = .disconnected
                    copy.verificationStatus = .unverified
                    copy.routeReachable = false
                    copy.verificationEvidence = ["Interface \(ifaceName) epoch changed; re-verification required"]
                } else {
                    copy.connectionStatus = .connected
                    copy.interfaceIndex = live.index
                    copy.ipv4Address = live.ipv4Addresses.first
                    copy.ipv6Address = live.ipv6Addresses.first(where: { !$0.hasPrefix("fe80:") })
                    copy.routeReachable = true
                    copy.verificationStatus = .verified
                    copy.epoch = live.epoch
                    copy.verificationEvidence = ["Manual mapping verified against active \(ifaceName)"]
                }
            } else if manual.localSOCKS5Port != nil || manual.localHTTPPort != nil {
                let port = manual.localSOCKS5Port ?? manual.localHTTPPort ?? 0
                let listening = context.listeningSockets.contains { $0.port == port }
                copy.connectionStatus = listening ? .connected : .disconnected
                copy.routeReachable = listening
                copy.verificationStatus = listening ? .verified : .disconnected
            } else {
                copy.connectionStatus = .disconnected
                copy.routeReachable = false
                copy.verificationStatus = .disconnected
            }
            return copy
        }
    }
}
