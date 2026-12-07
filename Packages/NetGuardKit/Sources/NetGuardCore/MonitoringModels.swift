import Foundation

public enum ConnectionState: String, Codable, Sendable, CaseIterable {
    case connecting
    case active
    case blocked
    case closed
    case terminatedOnRouteChange
}

public struct ConnectionRecord: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public let timestamp: Date
    public let applicationName: String
    public let processID: Int32
    public let bundleID: String?
    public let destinationHost: String?
    public let destinationIP: String
    public let destinationPort: UInt16
    public let transportProtocol: ProtocolFilter
    public let policyName: String
    public let routeDescription: String
    public let interfaceName: String?
    public var state: ConnectionState
    public var bytesSent: UInt64
    public var bytesReceived: UInt64
    public let blockReason: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        applicationName: String,
        processID: Int32,
        bundleID: String? = nil,
        destinationHost: String? = nil,
        destinationIP: String,
        destinationPort: UInt16,
        transportProtocol: ProtocolFilter,
        policyName: String,
        routeDescription: String,
        interfaceName: String? = nil,
        state: ConnectionState,
        bytesSent: UInt64 = 0,
        bytesReceived: UInt64 = 0,
        blockReason: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.applicationName = applicationName
        self.processID = processID
        self.bundleID = bundleID
        self.destinationHost = destinationHost
        self.destinationIP = destinationIP
        self.destinationPort = destinationPort
        self.transportProtocol = transportProtocol
        self.policyName = policyName
        self.routeDescription = routeDescription
        self.interfaceName = interfaceName
        self.state = state
        self.bytesSent = bytesSent
        self.bytesReceived = bytesReceived
        self.blockReason = blockReason
    }
}

public enum SecurityEventKind: String, Codable, Sendable, CaseIterable {
    case vpnDisconnected
    case vpnConnected
    case proxyUnavailable
    case routeChanged
    case connectionBlocked
    case unknownTunnelDetected
    case dnsPolicyViolation
    case extensionUnavailable
    case policyConflict
    case protectionRestored
    case configurationError
    case interfaceReused
}

public enum SecuritySeverity: String, Codable, Sendable, CaseIterable {
    case info
    case warning
    case critical
}

public struct SecurityEvent: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public let timestamp: Date
    public let kind: SecurityEventKind
    public let severity: SecuritySeverity
    public let title: String
    public let message: String
    public let relatedApp: String?
    public let relatedInterface: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        kind: SecurityEventKind,
        severity: SecuritySeverity,
        title: String,
        message: String,
        relatedApp: String? = nil,
        relatedInterface: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.severity = severity
        self.title = title
        self.message = message
        self.relatedApp = relatedApp
        self.relatedInterface = relatedInterface
    }
}

public enum ProtectionStatus: String, Codable, Sendable, CaseIterable {
    case protected
    case partialProtection
    case blocked
    case unverified
    case error
    case disabled
}

public enum ExtensionActivationState: String, Codable, Sendable, CaseIterable {
    case active
    case awaitingUserApproval
    case notInstalled
    case unavailableSigningRequired
    case error
}

public struct ExtensionHealth: Codable, Sendable, Equatable {
    public let transparentProxyState: ExtensionActivationState
    public let contentFilterState: ExtensionActivationState
    public let dnsProxyState: ExtensionActivationState
    public let backgroundServiceRunning: Bool
    public let lastHeartbeat: Date?
    public let statusDetail: String

    public init(
        transparentProxyState: ExtensionActivationState = .notInstalled,
        contentFilterState: ExtensionActivationState = .notInstalled,
        dnsProxyState: ExtensionActivationState = .notInstalled,
        backgroundServiceRunning: Bool = false,
        lastHeartbeat: Date? = nil,
        statusDetail: String = "System extension not activated"
    ) {
        self.transparentProxyState = transparentProxyState
        self.contentFilterState = contentFilterState
        self.dnsProxyState = dnsProxyState
        self.backgroundServiceRunning = backgroundServiceRunning
        self.lastHeartbeat = lastHeartbeat
        self.statusDetail = statusDetail
    }

    public var isFullyOperational: Bool {
        transparentProxyState == .active && backgroundServiceRunning
    }
}

public enum AppLanguage: String, Codable, Sendable, CaseIterable {
    case system
    case english = "en"
    case russian = "ru"
}

public enum AppTheme: String, Codable, Sendable, CaseIterable {
    case system
    case light
    case dark
}

public struct UserPreferences: Codable, Sendable, Equatable {
    public var language: AppLanguage
    public var theme: AppTheme
    public var launchAtLogin: Bool
    public var notificationsEnabled: Bool
    public var defaultPolicy: RoutingPolicy
    public var maxLogEntries: Int
    public var statsRefreshIntervalSeconds: Double
    public var hasCompletedOnboarding: Bool

    public init(
        language: AppLanguage = .english,
        theme: AppTheme = .system,
        launchAtLogin: Bool = false,
        notificationsEnabled: Bool = true,
        defaultPolicy: RoutingPolicy = .direct,
        maxLogEntries: Int = 2000,
        statsRefreshIntervalSeconds: Double = 2.0,
        hasCompletedOnboarding: Bool = false
    ) {
        self.language = language
        self.theme = theme
        self.launchAtLogin = launchAtLogin
        self.notificationsEnabled = notificationsEnabled
        self.defaultPolicy = defaultPolicy
        self.maxLogEntries = maxLogEntries
        self.statsRefreshIntervalSeconds = statsRefreshIntervalSeconds
        self.hasCompletedOnboarding = hasCompletedOnboarding
    }
}

public struct AppConfiguration: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 1

    public var schemaVersion: Int
    public var policyVersion: Int
    public var globalKillSwitchActive: Bool
    public var applicationRules: [ApplicationRule]
    public var domainRuleGroups: [DomainRuleGroup]
    public var vpnGroups: [VPNGroup]
    public var trustedVPNProviderIDs: Set<String>
    public var manualVPNProviders: [VPNProviderInfo]
    public var trustedInterfaceNames: Set<String>
    public var proxies: [ProxyConfig]
    public var browserProfiles: [BrowserProfileConfig]
    public var dnsConfiguration: DNSConfiguration
    public var preferences: UserPreferences

    public init(
        schemaVersion: Int = AppConfiguration.currentSchemaVersion,
        policyVersion: Int = 1,
        globalKillSwitchActive: Bool = false,
        applicationRules: [ApplicationRule] = [],
        domainRuleGroups: [DomainRuleGroup] = [],
        vpnGroups: [VPNGroup] = [],
        trustedVPNProviderIDs: Set<String> = [],
        manualVPNProviders: [VPNProviderInfo] = [],
        trustedInterfaceNames: Set<String> = [],
        proxies: [ProxyConfig] = [],
        browserProfiles: [BrowserProfileConfig] = [],
        dnsConfiguration: DNSConfiguration = DNSConfiguration(),
        preferences: UserPreferences = UserPreferences()
    ) {
        self.schemaVersion = schemaVersion
        self.policyVersion = policyVersion
        self.globalKillSwitchActive = globalKillSwitchActive
        self.applicationRules = applicationRules
        self.domainRuleGroups = domainRuleGroups
        self.vpnGroups = vpnGroups
        self.trustedVPNProviderIDs = trustedVPNProviderIDs
        self.manualVPNProviders = manualVPNProviders
        self.trustedInterfaceNames = trustedInterfaceNames
        self.proxies = proxies
        self.browserProfiles = browserProfiles
        self.dnsConfiguration = dnsConfiguration
        self.preferences = preferences
    }
}
