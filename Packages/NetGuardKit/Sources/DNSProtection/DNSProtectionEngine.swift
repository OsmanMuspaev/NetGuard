import Foundation
import NetGuardCore
import InterfaceManager
import ProxyEngine

public struct DNSLeakDiagnostic: Codable, Sendable, Equatable {
    public let systemResolvers: [String]
    public let vpnTunnelResolvers: [String]
    public let hasDirectResolverLeakRisk: Bool
    public let sharedSystemResolverLimitationNoted: Bool
    public let recommendations: [String]

    public init(
        systemResolvers: [String],
        vpnTunnelResolvers: [String],
        hasDirectResolverLeakRisk: Bool,
        sharedSystemResolverLimitationNoted: Bool = true,
        recommendations: [String]
    ) {
        self.systemResolvers = systemResolvers
        self.vpnTunnelResolvers = vpnTunnelResolvers
        self.hasDirectResolverLeakRisk = hasDirectResolverLeakRisk
        self.sharedSystemResolverLimitationNoted = sharedSystemResolverLimitationNoted
        self.recommendations = recommendations
    }
}

public enum DNSVerdict: Sendable, Equatable {
    case allowViaRoute(ResolvedRoute, server: String?)
    case allowRemoteProxyDNS(proxyID: UUID)
    case block(reason: String)
}

/// Enforces DNS routing policies and detects potential DNS / DoH / DoT / IPv6 leak paths.
public actor DNSProtectionEngine {
    private static let knownDoHHosts: Set<String> = [
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.nextdns.io",
        "dns.adguard-dns.com"
    ]

    public init() {}

    public func evaluateDNSFlow(
        destinationHost: String?,
        destinationIP: String?,
        destinationPort: UInt16,
        isIPv6: Bool,
        selectedRoute: ResolvedRoute,
        dnsConfig: DNSConfiguration
    ) -> DNSVerdict {
        // Blocked route -> always block DNS
        if case .block(let reason) = selectedRoute {
            return .block(reason: "DNS blocked: \(reason)")
        }

        // Direct route -> only allow DNS if policy does not require DNS leak blocking
        if selectedRoute.isDirect && dnsConfig.mode == .systemDefault && !dnsConfig.blockDirectPort53 {
            return .allowViaRoute(selectedRoute, server: destinationIP)
        }

        // Protected route checks
        if isIPv6 && dnsConfig.enforceIPv6Protection {
            // Allow IPv6 DNS only if the route itself is a verified VPN tunnel; block direct IPv6 DNS.
            if case .proxy = selectedRoute {
                return .block(reason: "Direct IPv6 DNS blocked under proxy policy")
            }
        }

        // Unauthorized DoT (port 853)
        if destinationPort == 853 && dnsConfig.blockUnauthorizedDoT {
            return .block(reason: "Unauthorized DNS-over-TLS (port 853) blocked for protected flow")
        }

        // Unauthorized DoH (port 443 to well-known DoH providers)
        if destinationPort == 443,
           dnsConfig.blockUnauthorizedDoH,
           let host = destinationHost?.lowercased(),
           Self.knownDoHHosts.contains(host) {
            return .block(reason: "Unauthorized DNS-over-HTTPS to \(host) blocked to prevent DNS policy bypass")
        }

        // Standard DNS port 53
        switch dnsConfig.mode {
        case .remoteProxyDNS:
            switch selectedRoute {
            case .proxy(let proxyID, _), .vpnPlusProxy(_, _, _, _, let proxyID):
                return .allowRemoteProxyDNS(proxyID: proxyID)
            default:
                return .block(reason: "Remote Proxy DNS requested, but active route is not a proxy")
            }

        case .followRouteVPN:
            switch selectedRoute {
            case .vpn, .vpnPlusProxy, .interface:
                return .allowViaRoute(selectedRoute, server: dnsConfig.customServers.first ?? destinationIP)
            case .proxy(let proxyID, _):
                return .allowRemoteProxyDNS(proxyID: proxyID)
            default:
                return .block(reason: "Fail-closed: direct DNS disallowed for protected route")
            }

        case .customSecureDNS:
            guard let preferred = dnsConfig.customServers.first else {
                return .block(reason: "Custom secure DNS enabled but no DNS server configured")
            }
            return .allowViaRoute(selectedRoute, server: preferred)

        case .blockAllDirectDNS:
            if destinationPort == 53 && selectedRoute.isDirect {
                return .block(reason: "All direct port 53 DNS blocked")
            }
            return .allowViaRoute(selectedRoute, server: destinationIP)

        case .systemDefault:
            if dnsConfig.blockDirectPort53 {
                return .block(reason: "Direct port 53 DNS blocked by DNS leak protection")
            }
            return .allowViaRoute(selectedRoute, server: destinationIP)
        }
    }

    public func diagnoseSystemDNS(activeTunnelInterfaces: [NetworkInterfaceInfo]) -> DNSLeakDiagnostic {
        let output = readScutilDNS()
        var allResolvers: [String] = []
        var tunnelResolvers: [String] = []
        let tunnelNames = Set(activeTunnelInterfaces.map(\.name))

        var currentIf: String?
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("if_index") {
                if let parenStart = trimmed.firstIndex(of: "("),
                   let parenEnd = trimmed.firstIndex(of: ")") {
                    currentIf = String(trimmed[trimmed.index(after: parenStart)..<parenEnd])
                }
            } else if trimmed.hasPrefix("nameserver[") {
                if let colon = trimmed.firstIndex(of: ":") {
                    let ip = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if !allResolvers.contains(ip) {
                        allResolvers.append(ip)
                    }
                    if let iface = currentIf, tunnelNames.contains(iface), !tunnelResolvers.contains(ip) {
                        tunnelResolvers.append(ip)
                    }
                }
            }
        }

        let hasDirectRisk = !allResolvers.isEmpty && tunnelResolvers.isEmpty && !activeTunnelInterfaces.isEmpty
        var recs: [String] = []
        if hasDirectRisk {
            recs.append("Active VPN tunnel detected, but system DNS resolvers point to non-tunnel interfaces. Enable NetGuard DNS Proxy or Remote SOCKS5 DNS.")
        }
        recs.append("Note: macOS system daemons (mDNSResponder) execute DNS queries on behalf of multiple apps; strict DNS proxy mode is recommended for full leak prevention.")

        return DNSLeakDiagnostic(
            systemResolvers: allResolvers,
            vpnTunnelResolvers: tunnelResolvers,
            hasDirectResolverLeakRisk: hasDirectRisk,
            sharedSystemResolverLimitationNoted: true,
            recommendations: recs
        )
    }

    private func readScutilDNS() -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/scutil")
        proc.arguments = ["--dns"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            return String(data: data, encoding: .utf8) ?? ""
        } catch {
            return ""
        }
    }
}
