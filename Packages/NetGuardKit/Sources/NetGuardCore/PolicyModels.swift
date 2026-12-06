import Foundation

public enum RoutingPolicy: Codable, Sendable, Equatable, Hashable {
    case direct
    case block
    case anyTrustedVPN
    case specificVPN(providerID: String)
    case vpnGroup(groupID: UUID)
    case priorityRouting(steps: [PriorityRouteStep])
    case specificInterface(interfaceName: String, expectedEpochToken: String?)
    case proxyOnly(proxyID: UUID)
    case vpnPlusProxy(vpnProviderID: String?, proxyID: UUID)
    case customRoute(identifier: String, metadata: [String: String])

    public var displayName: String {
        switch self {
        case .direct: return "Direct"
        case .block: return "Block"
        case .anyTrustedVPN: return "Any Trusted VPN"
        case .specificVPN(let id): return "VPN: \(id)"
        case .vpnGroup: return "VPN Group"
        case .priorityRouting: return "Priority Routing"
        case .specificInterface(let name, _): return "Interface: \(name)"
        case .proxyOnly: return "Proxy Only"
        case .vpnPlusProxy(let vpn, _): return vpn.map { "\($0) + Proxy" } ?? "Any Trusted VPN + Proxy"
        case .customRoute(let id, _): return "Custom: \(id)"
        }
    }

    public var requiresProtection: Bool {
        switch self {
        case .direct: return false
        default: return true
        }
    }
}

public enum PriorityRouteStep: Codable, Sendable, Equatable, Hashable {
    case vpn(providerID: String)
    case anyTrustedVPN
    case proxy(proxyID: UUID)
    case vpnPlusProxy(vpnProviderID: String?, proxyID: UUID)
    case interface(name: String)
    case block
    case direct
}

public struct VPNGroup: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var name: String
    public var allowedProviderIDs: [String]
    public var allowFallbackToDirect: Bool

    public init(
        id: UUID = UUID(),
        name: String,
        allowedProviderIDs: [String],
        allowFallbackToDirect: Bool = false
    ) {
        self.id = id
        self.name = name
        self.allowedProviderIDs = allowedProviderIDs
        self.allowFallbackToDirect = allowFallbackToDirect
    }
}

public enum ResolvedRoute: Codable, Sendable, Equatable, Hashable {
    case direct(interfaceName: String)
    case block(reason: String)
    case vpn(providerID: String, interfaceName: String, interfaceIndex: UInt32, epochToken: String)
    case interface(interfaceName: String, interfaceIndex: UInt32, epochToken: String)
    case proxy(proxyID: UUID, baseInterfaceName: String?)
    case vpnPlusProxy(providerID: String, interfaceName: String, interfaceIndex: UInt32, epochToken: String, proxyID: UUID)

    public var isBlocked: Bool {
        if case .block = self { return true }
        return false
    }

    public var isDirect: Bool {
        if case .direct = self { return true }
        return false
    }
}

public struct PolicyDecision: Codable, Sendable, Equatable {
    public let effectivePolicy: RoutingPolicy
    public let allowedRoutes: [ResolvedRoute]
    public let selectedRoute: ResolvedRoute
    public let decisionReason: String
    public let matchingRules: [String]
    public let timestamp: Date
    public let policyVersion: Int

    public init(
        effectivePolicy: RoutingPolicy,
        allowedRoutes: [ResolvedRoute],
        selectedRoute: ResolvedRoute,
        decisionReason: String,
        matchingRules: [String],
        timestamp: Date = Date(),
        policyVersion: Int
    ) {
        self.effectivePolicy = effectivePolicy
        self.allowedRoutes = allowedRoutes
        self.selectedRoute = selectedRoute
        self.decisionReason = decisionReason
        self.matchingRules = matchingRules
        self.timestamp = timestamp
        self.policyVersion = policyVersion
    }

    public var isBlocked: Bool { selectedRoute.isBlocked }
}

public enum ProtocolFilter: String, Codable, Sendable, CaseIterable {
    case any
    case tcp
    case udp
}

public enum IPVersionPolicy: String, Codable, Sendable, CaseIterable {
    case ipv4AndIPv6
    case ipv4OnlyBlockIPv6
    case ipv6Only
}

public struct ProcessIdentityDescriptor: Codable, Sendable, Equatable, Hashable {
    public let pid: Int32
    public let parentPID: Int32
    public let bundleID: String?
    public let executablePath: String
    public let signingIdentifier: String?
    public let teamID: String?
    public let isPlatformBinary: Bool
    public let browserProfileID: UUID?

    public init(
        pid: Int32,
        parentPID: Int32 = 0,
        bundleID: String? = nil,
        executablePath: String,
        signingIdentifier: String? = nil,
        teamID: String? = nil,
        isPlatformBinary: Bool = false,
        browserProfileID: UUID? = nil
    ) {
        self.pid = pid
        self.parentPID = parentPID
        self.bundleID = bundleID
        self.executablePath = executablePath
        self.signingIdentifier = signingIdentifier
        self.teamID = teamID
        self.isPlatformBinary = isPlatformBinary
        self.browserProfileID = browserProfileID
    }
}

public struct ApplicationRule: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var displayName: String
    public var bundleID: String?
    public var executablePath: String?
    public var signingIdentifier: String?
    public var teamID: String?
    public var policy: RoutingPolicy
    public var killSwitchEnabled: Bool
    public var protectChildProcesses: Bool
    public var protectBackgroundProcesses: Bool
    public var dnsPolicy: DNSPolicyMode
    public var allowedDomains: [String]
    public var deniedDomains: [String]
    public var allowLocalNetwork: Bool
    public var allowTCP: Bool
    public var allowUDP: Bool
    public var ipVersionPolicy: IPVersionPolicy
    public var notificationsEnabled: Bool
    public var loggingEnabled: Bool
    public var isEnabled: Bool

    public init(
        id: UUID = UUID(),
        displayName: String,
        bundleID: String? = nil,
        executablePath: String? = nil,
        signingIdentifier: String? = nil,
        teamID: String? = nil,
        policy: RoutingPolicy = .anyTrustedVPN,
        killSwitchEnabled: Bool = true,
        protectChildProcesses: Bool = true,
        protectBackgroundProcesses: Bool = true,
        dnsPolicy: DNSPolicyMode = .followRouteVPN,
        allowedDomains: [String] = [],
        deniedDomains: [String] = [],
        allowLocalNetwork: Bool = false,
        allowTCP: Bool = true,
        allowUDP: Bool = true,
        ipVersionPolicy: IPVersionPolicy = .ipv4OnlyBlockIPv6,
        notificationsEnabled: Bool = true,
        loggingEnabled: Bool = true,
        isEnabled: Bool = true
    ) {
        self.id = id
        self.displayName = displayName
        self.bundleID = bundleID
        self.executablePath = executablePath
        self.signingIdentifier = signingIdentifier
        self.teamID = teamID
        self.policy = policy
        self.killSwitchEnabled = killSwitchEnabled
        self.protectChildProcesses = protectChildProcesses
        self.protectBackgroundProcesses = protectBackgroundProcesses
        self.dnsPolicy = dnsPolicy
        self.allowedDomains = allowedDomains
        self.deniedDomains = deniedDomains
        self.allowLocalNetwork = allowLocalNetwork
        self.allowTCP = allowTCP
        self.allowUDP = allowUDP
        self.ipVersionPolicy = ipVersionPolicy
        self.notificationsEnabled = notificationsEnabled
        self.loggingEnabled = loggingEnabled
        self.isEnabled = isEnabled
    }
}

public enum DomainMatchType: String, Codable, Sendable, CaseIterable {
    case exactDomain
    case subdomain
    case wildcard
    case ipAddress
    case cidr
}

public struct DomainRule: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var pattern: String
    public var matchType: DomainMatchType
    public var port: UInt16?
    public var protocolFilter: ProtocolFilter
    public var policy: RoutingPolicy
    public var isEnabled: Bool
    public var notes: String?

    public init(
        id: UUID = UUID(),
        pattern: String,
        matchType: DomainMatchType,
        port: UInt16? = nil,
        protocolFilter: ProtocolFilter = .any,
        policy: RoutingPolicy,
        isEnabled: Bool = true,
        notes: String? = nil
    ) {
        self.id = id
        self.pattern = pattern
        self.matchType = matchType
        self.port = port
        self.protocolFilter = protocolFilter
        self.policy = policy
        self.isEnabled = isEnabled
        self.notes = notes
    }
}

public struct DomainRuleGroup: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var name: String
    public var description: String
    public var isBuiltIn: Bool
    public var isEnabled: Bool
    public var policy: RoutingPolicy
    public var rules: [DomainRule]

    public init(
        id: UUID = UUID(),
        name: String,
        description: String = "",
        isBuiltIn: Bool = false,
        isEnabled: Bool = true,
        policy: RoutingPolicy = .anyTrustedVPN,
        rules: [DomainRule] = []
    ) {
        self.id = id
        self.name = name
        self.description = description
        self.isBuiltIn = isBuiltIn
        self.isEnabled = isEnabled
        self.policy = policy
        self.rules = rules
    }
}

public enum BrowserEngineType: String, Codable, Sendable, CaseIterable {
    case googleChrome
    case chromium
    case brave
    case microsoftEdge
    case firefox

    public var displayName: String {
        switch self {
        case .googleChrome: return "Google Chrome"
        case .chromium: return "Chromium"
        case .brave: return "Brave"
        case .microsoftEdge: return "Microsoft Edge"
        case .firefox: return "Firefox"
        }
    }

    public var defaultAppPath: String {
        switch self {
        case .googleChrome: return "/Applications/Google Chrome.app"
        case .chromium: return "/Applications/Chromium.app"
        case .brave: return "/Applications/Brave Browser.app"
        case .microsoftEdge: return "/Applications/Microsoft Edge.app"
        case .firefox: return "/Applications/Firefox.app"
        }
    }

    public var bundleID: String {
        switch self {
        case .googleChrome: return "com.google.Chrome"
        case .chromium: return "org.chromium.Chromium"
        case .brave: return "com.brave.Browser"
        case .microsoftEdge: return "com.microsoft.edgemac"
        case .firefox: return "org.mozilla.firefox"
        }
    }
}

public struct BrowserProfileConfig: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var name: String
    public var iconName: String
    public var browserType: BrowserEngineType
    public var userDataDirectory: String
    public var policy: RoutingPolicy
    public var dnsPolicy: DNSPolicyMode
    public var blockWebRTCLeaks: Bool
    public var disableQUIC: Bool
    public var isRunning: Bool
    public var activePID: Int32?
    public var isolationVerified: Bool

    public init(
        id: UUID = UUID(),
        name: String,
        iconName: String = "globe",
        browserType: BrowserEngineType = .googleChrome,
        userDataDirectory: String,
        policy: RoutingPolicy = .anyTrustedVPN,
        dnsPolicy: DNSPolicyMode = .followRouteVPN,
        blockWebRTCLeaks: Bool = true,
        disableQUIC: Bool = true,
        isRunning: Bool = false,
        activePID: Int32? = nil,
        isolationVerified: Bool = false
    ) {
        self.id = id
        self.name = name
        self.iconName = iconName
        self.browserType = browserType
        self.userDataDirectory = userDataDirectory
        self.policy = policy
        self.dnsPolicy = dnsPolicy
        self.blockWebRTCLeaks = blockWebRTCLeaks
        self.disableQUIC = disableQUIC
        self.isRunning = isRunning
        self.activePID = activePID
        self.isolationVerified = isolationVerified
    }
}
