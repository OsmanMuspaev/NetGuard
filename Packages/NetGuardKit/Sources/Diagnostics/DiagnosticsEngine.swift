import BrowserIsolation
import DNSProtection
import Foundation
import InterfaceManager
import NetGuardCore
import PolicyEngine
import ProxyEngine
import RouteEngine
import VPNDiscovery

public enum DiagnosticStatus: String, Codable, Sendable {
    case pass
    case warning
    case fail
    case skipped
}

public struct DiagnosticCheckItem: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let status: DiagnosticStatus
    public let summary: String
    public let details: [String]

    public init(
        id: String,
        title: String,
        status: DiagnosticStatus,
        summary: String,
        details: [String] = []
    ) {
        self.id = id
        self.title = title
        self.status = status
        self.summary = summary
        self.details = details
    }
}

public struct SanitizedDiagnosticReport: Codable, Sendable, Equatable {
    public let generatedAt: Date
    public let appVersion: String
    public let macOSVersion: String
    public let architecture: String
    public let protectionStatus: ProtectionStatus
    public let checks: [DiagnosticCheckItem]
    public let activeInterfaceSummary: [String]
    public let vpnProviderSummary: [String]

    public init(
        generatedAt: Date = Date(),
        appVersion: String = "0.9.0",
        macOSVersion: String = ProcessInfo.processInfo.operatingSystemVersionString,
        architecture: String = DiagnosticsEngine.currentArchitecture(),
        protectionStatus: ProtectionStatus,
        checks: [DiagnosticCheckItem],
        activeInterfaceSummary: [String],
        vpnProviderSummary: [String]
    ) {
        self.generatedAt = generatedAt
        self.appVersion = appVersion
        self.macOSVersion = macOSVersion
        self.architecture = architecture
        self.protectionStatus = protectionStatus
        self.checks = checks
        self.activeInterfaceSummary = activeInterfaceSummary
        self.vpnProviderSummary = vpnProviderSummary
    }
}

/// Runs network, DNS, IPv6, proxy chain, VPN conflict, extension, and browser isolation diagnostics.
/// Exported reports are strictly sanitized and never include passwords, tokens, or private user payloads.
public actor DiagnosticsEngine {
    private let routeEngine: RouteEngine

    public init(routeEngine: RouteEngine) {
        self.routeEngine = routeEngine
    }

    public static func currentArchitecture() -> String {
        #if arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "x86_64"
        #else
        return "unknown"
        #endif
    }

    public func runFullDiagnostics() async -> SanitizedDiagnosticReport {
        let providers = await routeEngine.vpnDiscovery.discoverProviders()
        let interfaces = await routeEngine.interfaceManager.allInterfaces()
        let config = await routeEngine.currentConfiguration()
        let extHealth = await routeEngine.currentExtensionHealth()
        let protection = await routeEngine.currentProtectionStatus()

        var checks: [DiagnosticCheckItem] = []

        // 1. System Extension & Permissions Check
        checks.append(DiagnosticCheckItem(
            id: "system-extension",
            title: "System Extension & Enforcement",
            status: extHealth.isFullyOperational ? .pass : .warning,
            summary: extHealth.isFullyOperational ? "Transparent Proxy and background service active" : extHealth.statusDetail,
            details: [
                "Transparent Proxy: \(extHealth.transparentProxyState.rawValue)",
                "Content Filter: \(extHealth.contentFilterState.rawValue)",
                "DNS Proxy: \(extHealth.dnsProxyState.rawValue)",
                "Background Service: \(extHealth.backgroundServiceRunning ? "Running" : "Stopped")"
            ]
        ))

        // 2. Configuration Integrity
        let corrupted = await routeEngine.isConfigurationCorrupted()
        checks.append(DiagnosticCheckItem(
            id: "config-integrity",
            title: "Configuration Integrity",
            status: corrupted ? .fail : .pass,
            summary: corrupted ? "Configuration corrupted; fail-closed lockdown active" : "SHA-256 integrity verified (schema v\(config.schemaVersion))",
            details: ["Policy version: \(config.policyVersion)"]
        ))

        // 3. VPN Discovery & Conflict Check
        let verifiedVPNs = providers.filter(\.isUsableForProtectedTraffic)
        let ambiguousVPNs = providers.filter { $0.verificationStatus == .ambiguous }
        let unverifiedTunnels = providers.filter { $0.verificationStatus == .unverified && $0.connectionStatus == .connected }
        let vpnStatus: DiagnosticStatus
        if !ambiguousVPNs.isEmpty {
            vpnStatus = .fail
        } else if !unverifiedTunnels.isEmpty {
            vpnStatus = .warning
        } else if !verifiedVPNs.isEmpty {
            vpnStatus = .pass
        } else {
            vpnStatus = .warning
        }
        checks.append(DiagnosticCheckItem(
            id: "vpn-discovery",
            title: "VPN Discovery & Tunnel Attribution",
            status: vpnStatus,
            summary: "\(verifiedVPNs.count) verified VPN(s), \(unverifiedTunnels.count) unverified tunnel(s), \(ambiguousVPNs.count) conflict(s)",
            details: ambiguousVPNs.map { "Conflict on \($0.name) (\($0.interfaceName ?? "?"))" }
                + unverifiedTunnels.map { "Unverified active tunnel: \($0.name)" }
        ))

        // 4. IPv6 Exposure Check
        let physicalWithGlobalIPv6 = interfaces.filter {
            ($0.type == .wifi || $0.type == .ethernet) &&
            $0.ipv6Addresses.contains(where: { !$0.hasPrefix("fe80:") })
        }
        checks.append(DiagnosticCheckItem(
            id: "ipv6-protection",
            title: "IPv6 Leak Protection",
            status: config.dnsConfiguration.enforceIPv6Protection ? .pass : .warning,
            summary: config.dnsConfiguration.enforceIPv6Protection
                ? "IPv6 leak protection enforced for protected policies"
                : "IPv6 leak protection is disabled",
            details: physicalWithGlobalIPv6.isEmpty
                ? ["No global IPv6 address detected on physical interfaces"]
                : physicalWithGlobalIPv6.map { "Global IPv6 present on \($0.name)" }
        ))

        // 5. DNS Leak Diagnostics
        let activeTunnels = interfaces.filter { $0.type == .vpnTunnel && $0.isActive && $0.hasNonLinkLocalAddress }
        let dnsReport = await routeEngine.dnsEngine.diagnoseSystemDNS(activeTunnelInterfaces: activeTunnels)
        checks.append(DiagnosticCheckItem(
            id: "dns-protection",
            title: "DNS Leak Protection",
            status: dnsReport.hasDirectResolverLeakRisk ? .warning : .pass,
            summary: dnsReport.hasDirectResolverLeakRisk ? "Potential DNS leak configuration detected" : "DNS protection policies active",
            details: dnsReport.recommendations + ["System resolvers: \(dnsReport.systemResolvers.joined(separator: ", "))"]
        ))

        // 6. Proxy Chain Verification (policy-aware: never probes via physical interface if VPN is required)
        if config.proxies.isEmpty {
            checks.append(DiagnosticCheckItem(
                id: "proxy-chains",
                title: "Proxy & VPN+Proxy Chains",
                status: .skipped,
                summary: "No proxies configured"
            ))
        } else {
            var proxyDetails: [String] = []
            var anyFailed = false
            for proxy in config.proxies {
                var boundIdx: UInt32? = nil
                if let reqVPN = proxy.requiredBaseVPNProviderID {
                    guard let vpn = verifiedVPNs.first(where: { $0.id == reqVPN }),
                          let idx = vpn.interfaceIndex else {
                        anyFailed = true
                        proxyDetails.append("\(proxy.name): Blocked (required base VPN '\(reqVPN)' unavailable — direct probe skipped)")
                        continue
                    }
                    boundIdx = idx
                }
                let health = await routeEngine.proxyEngine.checkHealth(
                    proxy: proxy,
                    requiredInterfaceIndex: boundIdx
                )
                if health.isReachable {
                    proxyDetails.append("\(proxy.name) (\(proxy.type.rawValue)): Reachable (\(Int(health.latencyMs ?? 0)) ms)")
                } else {
                    anyFailed = true
                    proxyDetails.append("\(proxy.name): Unreachable (\(health.errorMessage ?? "error"))")
                }
            }
            checks.append(DiagnosticCheckItem(
                id: "proxy-chains",
                title: "Proxy & VPN+Proxy Chains",
                status: anyFailed ? .warning : .pass,
                summary: anyFailed ? "One or more proxies unreachable" : "All configured proxies reachable via permitted routes",
                details: proxyDetails
            ))
        }

        // 7. Browser Isolation Verification
        let protectedProfiles = config.browserProfiles.filter { $0.policy.requiresProtection }
        if protectedProfiles.isEmpty {
            checks.append(DiagnosticCheckItem(
                id: "browser-isolation",
                title: "Browser Profile Isolation",
                status: .skipped,
                summary: "No protected browser profiles configured"
            ))
        } else {
            let unverified = protectedProfiles.filter { !$0.isolationVerified }
            checks.append(DiagnosticCheckItem(
                id: "browser-isolation",
                title: "Browser Profile Isolation",
                status: (extHealth.isFullyOperational && unverified.isEmpty) ? .pass : .warning,
                summary: extHealth.isFullyOperational
                    ? "\(protectedProfiles.count) protected profile(s) configured"
                    : "System Extension required to enforce browser profile isolation",
                details: protectedProfiles.map { "\($0.name) (\($0.browserType.displayName)): policy=\($0.policy.displayName), WebRTC block=\($0.blockWebRTCLeaks), QUIC disabled=\($0.disableQUIC)" }
            ))
        }

        let ifaceSummary = interfaces
            .filter(\.isActive)
            .map { "\($0.name) [\($0.type.rawValue)] idx=\($0.index) mtu=\($0.mtu) route=\($0.hasRoute)" }

        let vpnSummary = providers.map {
            "\($0.name) (id=\($0.id)) status=\($0.connectionStatus.rawValue) verify=\($0.verificationStatus.rawValue) iface=\($0.interfaceName ?? "none")"
        }

        return SanitizedDiagnosticReport(
            protectionStatus: protection,
            checks: checks,
            activeInterfaceSummary: ifaceSummary,
            vpnProviderSummary: vpnSummary
        )
    }

    public func exportSanitizedJSON(report: SanitizedDiagnosticReport) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(report)
    }
}
