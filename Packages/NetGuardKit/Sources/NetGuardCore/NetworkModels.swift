import Foundation

public enum InterfaceType: String, Codable, Sendable, CaseIterable {
    case wifi
    case ethernet
    case loopback
    case vpnTunnel
    case virtual
    case bridge
    case cellular
    case other
}

public enum TrustStatus: String, Codable, Sendable, CaseIterable {
    case trusted
    case untrusted
    case unverified
    case blocked
}

/// Cryptographic-style fingerprint of a specific interface incarnation.
/// Prevents stale utun reuse when one VPN disconnects and another VPN acquires the same utun number.
public struct RouteEpoch: Codable, Sendable, Hashable, Equatable {
    public let interfaceName: String
    public let interfaceIndex: UInt32
    public let ipv4Address: String?
    public let ipv6Address: String?
    public let mtu: Int
    public let ownerHint: String?
    public let observedAt: Date
    public let epochToken: String

    public init(
        interfaceName: String,
        interfaceIndex: UInt32,
        ipv4Address: String?,
        ipv6Address: String?,
        mtu: Int,
        ownerHint: String? = nil,
        observedAt: Date = Date()
    ) {
        self.interfaceName = interfaceName
        self.interfaceIndex = interfaceIndex
        self.ipv4Address = ipv4Address
        self.ipv6Address = ipv6Address
        self.mtu = mtu
        self.ownerHint = ownerHint
        self.observedAt = observedAt
        self.epochToken = "\(interfaceName):\(interfaceIndex):\(ipv4Address ?? "-"):\(ipv6Address ?? "-"):\(mtu):\(ownerHint ?? "-")"
    }

    public func matchesIdentity(of other: RouteEpoch) -> Bool {
        interfaceName == other.interfaceName &&
        interfaceIndex == other.interfaceIndex &&
        ipv4Address == other.ipv4Address &&
        ipv6Address == other.ipv6Address &&
        mtu == other.mtu &&
        ownerHint == other.ownerHint
    }
}

public struct NetworkInterfaceInfo: Identifiable, Codable, Sendable, Equatable {
    public var id: String { name }
    public let name: String
    public let displayName: String
    public let type: InterfaceType
    public let index: UInt32
    public let isUp: Bool
    public let isRunning: Bool
    public let isPointToPoint: Bool
    public let ipv4Addresses: [String]
    public let ipv6Addresses: [String]
    public let mtu: Int
    public let hasRoute: Bool
    public let bytesIn: UInt64
    public let bytesOut: UInt64
    public var associatedVPNProviderID: String?
    public var trustStatus: TrustStatus
    public let epoch: RouteEpoch

    public init(
        name: String,
        displayName: String,
        type: InterfaceType,
        index: UInt32,
        isUp: Bool,
        isRunning: Bool,
        isPointToPoint: Bool = false,
        ipv4Addresses: [String] = [],
        ipv6Addresses: [String] = [],
        mtu: Int = 1500,
        hasRoute: Bool = false,
        bytesIn: UInt64 = 0,
        bytesOut: UInt64 = 0,
        associatedVPNProviderID: String? = nil,
        trustStatus: TrustStatus = .unverified,
        epoch: RouteEpoch? = nil
    ) {
        self.name = name
        self.displayName = displayName
        self.type = type
        self.index = index
        self.isUp = isUp
        self.isRunning = isRunning
        self.isPointToPoint = isPointToPoint
        self.ipv4Addresses = ipv4Addresses
        self.ipv6Addresses = ipv6Addresses
        self.mtu = mtu
        self.hasRoute = hasRoute
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.associatedVPNProviderID = associatedVPNProviderID
        self.trustStatus = trustStatus
        self.epoch = epoch ?? RouteEpoch(
            interfaceName: name,
            interfaceIndex: index,
            ipv4Address: ipv4Addresses.first,
            ipv6Address: ipv6Addresses.first(where: { !$0.hasPrefix("fe80:") }),
            mtu: mtu,
            ownerHint: associatedVPNProviderID
        )
    }

    public var isActive: Bool { isUp && isRunning }

    public var hasNonLinkLocalAddress: Bool {
        !ipv4Addresses.isEmpty || ipv6Addresses.contains(where: { !$0.hasPrefix("fe80:") })
    }
}

public enum VPNVerificationStatus: String, Codable, Sendable, CaseIterable {
    case verified
    case unverified
    case ambiguous
    case disconnected
    case unsupported
    case error
}

public enum VPNConnectionStatus: String, Codable, Sendable, CaseIterable {
    case connected
    case connecting
    case disconnected
    case disconnecting
    case unknown
}

public enum VPNTunnelMode: String, Codable, Sendable, CaseIterable {
    case utun
    case systemExtension
    case localProxy
    case hybrid
    case unknown
}

public struct VPNProviderInfo: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public var name: String
    public var bundleID: String?
    public var appPath: String?
    public var extensionBundleID: String?
    public var isInstalled: Bool
    public var isAppRunning: Bool
    public var connectionStatus: VPNConnectionStatus
    public var interfaceName: String?
    public var interfaceIndex: UInt32?
    public var tunnelMode: VPNTunnelMode
    public var vpnProtocol: String?
    public var ipv4Address: String?
    public var ipv6Address: String?
    public var routeReachable: Bool
    public var externalIP: String?
    public var localSOCKS5Port: UInt16?
    public var localHTTPPort: UInt16?
    public var lastStateChange: Date
    public var verificationStatus: VPNVerificationStatus
    public var verificationEvidence: [String]
    public var isTrusted: Bool
    public var isManual: Bool
    public var epoch: RouteEpoch?

    public init(
        id: String,
        name: String,
        bundleID: String? = nil,
        appPath: String? = nil,
        extensionBundleID: String? = nil,
        isInstalled: Bool = false,
        isAppRunning: Bool = false,
        connectionStatus: VPNConnectionStatus = .disconnected,
        interfaceName: String? = nil,
        interfaceIndex: UInt32? = nil,
        tunnelMode: VPNTunnelMode = .unknown,
        vpnProtocol: String? = nil,
        ipv4Address: String? = nil,
        ipv6Address: String? = nil,
        routeReachable: Bool = false,
        externalIP: String? = nil,
        localSOCKS5Port: UInt16? = nil,
        localHTTPPort: UInt16? = nil,
        lastStateChange: Date = Date(),
        verificationStatus: VPNVerificationStatus = .disconnected,
        verificationEvidence: [String] = [],
        isTrusted: Bool = false,
        isManual: Bool = false,
        epoch: RouteEpoch? = nil
    ) {
        self.id = id
        self.name = name
        self.bundleID = bundleID
        self.appPath = appPath
        self.extensionBundleID = extensionBundleID
        self.isInstalled = isInstalled
        self.isAppRunning = isAppRunning
        self.connectionStatus = connectionStatus
        self.interfaceName = interfaceName
        self.interfaceIndex = interfaceIndex
        self.tunnelMode = tunnelMode
        self.vpnProtocol = vpnProtocol
        self.ipv4Address = ipv4Address
        self.ipv6Address = ipv6Address
        self.routeReachable = routeReachable
        self.externalIP = externalIP
        self.localSOCKS5Port = localSOCKS5Port
        self.localHTTPPort = localHTTPPort
        self.lastStateChange = lastStateChange
        self.verificationStatus = verificationStatus
        self.verificationEvidence = verificationEvidence
        self.isTrusted = isTrusted
        self.isManual = isManual
        self.epoch = epoch
    }

    public var isUsableForProtectedTraffic: Bool {
        connectionStatus == .connected &&
        verificationStatus == .verified &&
        routeReachable &&
        (interfaceName != nil || localSOCKS5Port != nil || localHTTPPort != nil)
    }
}

public enum ProxyProtocol: String, Codable, Sendable, CaseIterable {
    case socks5
    case httpConnect
    case httpsProxy
}

public struct ProxyHealthResult: Codable, Sendable, Equatable {
    public let isReachable: Bool
    public let latencyMs: Double?
    public let externalIP: String?
    public let checkedAt: Date
    public let errorMessage: String?

    public init(
        isReachable: Bool,
        latencyMs: Double? = nil,
        externalIP: String? = nil,
        checkedAt: Date = Date(),
        errorMessage: String? = nil
    ) {
        self.isReachable = isReachable
        self.latencyMs = latencyMs
        self.externalIP = externalIP
        self.checkedAt = checkedAt
        self.errorMessage = errorMessage
    }
}

public struct ProxyConfig: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var name: String
    public var type: ProxyProtocol
    public var host: String
    public var port: UInt16
    public var username: String?
    /// Keychain account reference for the password; never stores plaintext secret.
    public var keychainPasswordKey: String?
    public var requiresAuthentication: Bool
    public var remoteDNS: Bool
    public var supportsUDP: Bool
    /// Optional VPN provider ID that MUST carry traffic to this proxy.
    public var requiredBaseVPNProviderID: String?
    public var lastHealth: ProxyHealthResult?

    public init(
        id: UUID = UUID(),
        name: String,
        type: ProxyProtocol = .socks5,
        host: String,
        port: UInt16,
        username: String? = nil,
        keychainPasswordKey: String? = nil,
        requiresAuthentication: Bool = false,
        remoteDNS: Bool = true,
        supportsUDP: Bool = false,
        requiredBaseVPNProviderID: String? = nil,
        lastHealth: ProxyHealthResult? = nil
    ) {
        self.id = id
        self.name = name
        self.type = type
        self.host = host
        self.port = port
        self.username = username
        self.keychainPasswordKey = keychainPasswordKey
        self.requiresAuthentication = requiresAuthentication
        self.remoteDNS = remoteDNS
        self.supportsUDP = supportsUDP
        self.requiredBaseVPNProviderID = requiredBaseVPNProviderID
        self.lastHealth = lastHealth
    }
}

public enum DNSPolicyMode: String, Codable, Sendable, CaseIterable {
    case followRouteVPN
    case remoteProxyDNS
    case customSecureDNS
    case blockAllDirectDNS
    case systemDefault
}

public struct DNSConfiguration: Codable, Sendable, Equatable {
    public var mode: DNSPolicyMode
    public var customServers: [String]
    public var blockDirectPort53: Bool
    public var blockUnauthorizedDoH: Bool
    public var blockUnauthorizedDoT: Bool
    public var enforceIPv6Protection: Bool
    public var strictSystemResolverMode: Bool

    public init(
        mode: DNSPolicyMode = .followRouteVPN,
        customServers: [String] = ["1.1.1.1", "9.9.9.9"],
        blockDirectPort53: Bool = true,
        blockUnauthorizedDoH: Bool = true,
        blockUnauthorizedDoT: Bool = true,
        enforceIPv6Protection: Bool = true,
        strictSystemResolverMode: Bool = true
    ) {
        self.mode = mode
        self.customServers = customServers
        self.blockDirectPort53 = blockDirectPort53
        self.blockUnauthorizedDoH = blockUnauthorizedDoH
        self.blockUnauthorizedDoT = blockUnauthorizedDoT
        self.enforceIPv6Protection = enforceIPv6Protection
        self.strictSystemResolverMode = strictSystemResolverMode
    }
}
