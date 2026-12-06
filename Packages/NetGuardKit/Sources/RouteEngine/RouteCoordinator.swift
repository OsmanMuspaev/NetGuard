import Foundation
import NetGuardCore
import InterfaceManager
import ProcessIdentity
import VPNDiscovery
import PolicyEngine
import ProxyEngine
import DNSProtection
import SecureStorage

/// Central runtime coordinator connecting Discovery, Policy Evaluation, Fail-Closed Flow Tracking, and Security Events.
public actor RouteEngine {
    public let interfaceManager: InterfaceManager
    public let processResolver: ProcessIdentityResolver
    public let vpnDiscovery: VPNDiscoveryEngine
    public let policyEvaluator: PolicyEvaluator
    public let proxyEngine: ProxyEngine
    public let dnsEngine: DNSProtectionEngine
    public let configStore: ConfigurationStore

    private var configuration: AppConfiguration
    private var configurationCorrupted: Bool = false
    private var extensionHealth: ExtensionHealth = ExtensionHealth()
    private var proxyReachability: [UUID: Bool] = [:]
    private var proxyReachabilityViaVPN: [String: Set<UUID>] = [:]
    private var activeConnections: [UUID: ConnectionRecord] = [:]
    private var connectionEpochMap: [UUID: String] = [:]
    private var securityEvents: [SecurityEvent] = []
    private var monitorTask: Task<Void, Never>?

    public init(
        interfaceManager: InterfaceManager = InterfaceManager(),
        processResolver: ProcessIdentityResolver = ProcessIdentityResolver(),
        vpnDiscovery: VPNDiscoveryEngine? = nil,
        policyEvaluator: PolicyEvaluator = PolicyEvaluator(),
        proxyEngine: ProxyEngine = ProxyEngine(),
        dnsEngine: DNSProtectionEngine = DNSProtectionEngine(),
        configStore: ConfigurationStore = ConfigurationStore()
    ) {
        self.interfaceManager = interfaceManager
        self.processResolver = processResolver
        self.vpnDiscovery = vpnDiscovery ?? VPNDiscoveryEngine(interfaceManager: interfaceManager)
        self.policyEvaluator = policyEvaluator
        self.proxyEngine = proxyEngine
        self.dnsEngine = dnsEngine
        self.configStore = configStore
        self.configuration = BuiltInRulePacks.defaultConfiguration()
    }

    public func bootstrap() async {
        do {
            let loaded = try await configStore.load()
            self.configuration = loaded
            self.configurationCorrupted = false
        } catch {
            self.configurationCorrupted = true
            recordEvent(
                kind: .configurationError,
                severity: .critical,
                title: "Configuration Integrity Error",
                message: "Configuration failed verification (\(error.localizedDescription)). Fail-closed lockdown active."
            )
        }

        await interfaceManager.setTrustedInterfaces(configuration.trustedInterfaceNames)
        await vpnDiscovery.updateConfiguration(
            trustedProviderIDs: configuration.trustedVPNProviderIDs,
            manualProviders: configuration.manualVPNProviders
        )
        await interfaceManager.startMonitoring()
        _ = await vpnDiscovery.discoverProviders()

        startInterfaceEventWatcher()
    }

    public func shutdown() async {
        monitorTask?.cancel()
        monitorTask = nil
        await interfaceManager.stopMonitoring()
    }

    public func currentConfiguration() -> AppConfiguration {
        configuration
    }

    public func isConfigurationCorrupted() -> Bool {
        configurationCorrupted
    }

    public func updateConfiguration(_ newConfig: AppConfiguration, persist: Bool = true) async throws {
        var updated = newConfig
        updated.policyVersion = configuration.policyVersion + 1
        self.configuration = updated
        self.configurationCorrupted = false

        if persist {
            try await configStore.save(updated)
        }

        await interfaceManager.setTrustedInterfaces(updated.trustedInterfaceNames)
        await vpnDiscovery.updateConfiguration(
            trustedProviderIDs: updated.trustedVPNProviderIDs,
            manualProviders: updated.manualVPNProviders
        )
        await reevaluateActiveConnections()
    }

    public func setExtensionHealth(_ health: ExtensionHealth) {
        self.extensionHealth = health
        if !health.isFullyOperational {
            recordEvent(
                kind: .extensionUnavailable,
                severity: .warning,
                title: "System Extension Not Active",
                message: health.statusDetail
            )
        }
    }

    public func currentExtensionHealth() -> ExtensionHealth {
        extensionHealth
    }

    public func setProxyReachability(_ isReachable: Bool, for proxyID: UUID, viaVPN providerID: String? = nil) async {
        if let providerID {
            var set = proxyReachabilityViaVPN[providerID] ?? []
            if isReachable {
                set.insert(proxyID)
            } else {
                set.remove(proxyID)
            }
            proxyReachabilityViaVPN[providerID] = set
        } else {
            proxyReachability[proxyID] = isReachable
        }
        if !isReachable {
            recordEvent(
                kind: .proxyUnavailable,
                severity: .warning,
                title: "Proxy Unavailable",
                message: "Proxy \(proxyID.uuidString.prefix(8)) became unreachable; dependent flows will fail closed."
            )
            await reevaluateActiveConnections()
        }
    }

    public func currentNetworkState() async -> NetworkRoutingState {
        let interfaces = await interfaceManager.allInterfaces()
        let providers = await vpnDiscovery.cachedProviders()
        let defaultDirect = interfaces.first(where: { ($0.type == .wifi || $0.type == .ethernet) && $0.isActive && $0.hasRoute })?.name
        return NetworkRoutingState(
            vpnProviders: providers,
            interfaces: interfaces,
            primaryDirectInterfaceName: defaultDirect,
            proxyReachability: proxyReachability,
            proxyReachabilityViaVPN: proxyReachabilityViaVPN
        )
    }

    public func evaluateFlow(_ request: ConnectionRequest) async -> PolicyDecision {
        if configurationCorrupted {
            return PolicyDecision(
                effectivePolicy: .block,
                allowedRoutes: [],
                selectedRoute: .block(reason: "Configuration corrupted — fail-closed lockdown active"),
                decisionReason: "Configuration corrupted — fail-closed lockdown active",
                matchingRules: ["Integrity Guard"],
                policyVersion: configuration.policyVersion
            )
        }
        let state = await currentNetworkState()
        let decision = policyEvaluator.evaluate(
            request: request,
            configuration: configuration,
            networkState: state
        )

        let appName = request.process.bundleID ?? request.process.executablePath
        let recordState: ConnectionState = decision.isBlocked ? .blocked : .active
        let (ifaceName, epochToken) = extractInterfaceAndEpoch(from: decision.selectedRoute)

        let record = ConnectionRecord(
            applicationName: appName,
            processID: request.process.pid,
            bundleID: request.process.bundleID,
            destinationHost: request.destinationHost,
            destinationIP: request.destinationIP,
            destinationPort: request.destinationPort,
            transportProtocol: request.transportProtocol,
            policyName: decision.effectivePolicy.displayName,
            routeDescription: decision.decisionReason,
            interfaceName: ifaceName,
            state: recordState,
            blockReason: decision.isBlocked ? decision.decisionReason : nil
        )
        registerConnection(record, epochToken: epochToken)

        if decision.isBlocked {
            recordEvent(
                kind: .connectionBlocked,
                severity: .warning,
                title: "Connection Blocked",
                message: "\(appName) -> \(request.destinationHost ?? request.destinationIP):\(request.destinationPort) (\(decision.decisionReason))",
                relatedApp: appName,
                relatedInterface: ifaceName
            )
        }

        return decision
    }

    /// Computes honest ProtectionStatus based on actual system extension state, config integrity, and verified routes.
    public func currentProtectionStatus() async -> ProtectionStatus {
        if configurationCorrupted {
            return .error
        }
        if configuration.globalKillSwitchActive {
            return .blocked
        }
        let protectedApps = configuration.applicationRules.filter { $0.isEnabled && $0.policy.requiresProtection }
        if protectedApps.isEmpty && configuration.domainRuleGroups.filter(\.isEnabled).isEmpty {
            return .disabled
        }
        if !extensionHealth.isFullyOperational {
            return .unverified
        }
        let state = await currentNetworkState()
        let hasAnyBlocked = activeConnections.values.contains { $0.state == .blocked }
        let hasVerifiedVPN = state.vpnProviders.contains { configuration.trustedVPNProviderIDs.contains($0.id) && $0.isUsableForProtectedTraffic }
        if hasAnyBlocked && !hasVerifiedVPN {
            return .blocked
        }
        return hasVerifiedVPN ? .protected : .partialProtection
    }

    public func connections() -> [ConnectionRecord] {
        activeConnections.values.sorted { $0.timestamp > $1.timestamp }
    }

    public func events() -> [SecurityEvent] {
        securityEvents
    }

    public func recordEvent(
        kind: SecurityEventKind,
        severity: SecuritySeverity,
        title: String,
        message: String,
        relatedApp: String? = nil,
        relatedInterface: String? = nil
    ) {
        let event = SecurityEvent(
            kind: kind,
            severity: severity,
            title: title,
            message: message,
            relatedApp: relatedApp,
            relatedInterface: relatedInterface
        )
        securityEvents.insert(event, at: 0)
        let maxEntries = max(100, configuration.preferences.maxLogEntries)
        if securityEvents.count > maxEntries {
            securityEvents.removeLast(securityEvents.count - maxEntries)
        }
    }

    // MARK: - Route Invalidation on Interface / Epoch Change

    private func startInterfaceEventWatcher() {
        monitorTask?.cancel()
        monitorTask = Task { [weak self] in
            guard let self else { return }
            let stream = await self.interfaceManager.events()
            for await event in stream {
                await self.handleInterfaceEvent(event)
            }
        }
    }

    public func handleInterfaceEvent(_ event: InterfaceChangeEvent) async {
        switch event {
        case .removed(let name, let prevEpoch):
            terminateConnections(forInterface: name, reason: "Interface \(name) disappeared")
            recordEvent(
                kind: name.hasPrefix("utun") ? .vpnDisconnected : .routeChanged,
                severity: .critical,
                title: "Interface Disconnected: \(name)",
                message: "Interface \(name) (epoch \(prevEpoch.epochToken)) removed; dependent flows terminated.",
                relatedInterface: name
            )
            _ = await vpnDiscovery.discoverProviders()

        case .epochChanged(let name, let oldEpoch, let newIface):
            terminateConnections(forInterface: name, reason: "Interface \(name) epoch changed (possible VPN reuse)")
            recordEvent(
                kind: .interfaceReused,
                severity: .critical,
                title: "Interface Epoch Changed: \(name)",
                message: "Interface \(name) identity changed from \(oldEpoch.epochToken) to \(newIface.epoch.epochToken). Stale trust invalidated.",
                relatedInterface: name
            )
            _ = await vpnDiscovery.discoverProviders()

        case .added(let iface):
            if iface.type == .vpnTunnel && iface.hasNonLinkLocalAddress {
                recordEvent(
                    kind: .unknownTunnelDetected,
                    severity: .info,
                    title: "New Tunnel Interface: \(iface.name)",
                    message: "Detected \(iface.name). Running VPN Discovery verification.",
                    relatedInterface: iface.name
                )
            }
            _ = await vpnDiscovery.discoverProviders()

        case .updated:
            break
        }
    }

    private func terminateConnections(forInterface ifaceName: String, reason: String) {
        for (id, var record) in activeConnections where record.interfaceName == ifaceName && record.state == .active {
            record.state = .terminatedOnRouteChange
            activeConnections[id] = record
            connectionEpochMap.removeValue(forKey: id)
        }
    }

    private func reevaluateActiveConnections() async {
        // Mark active protected connections whose interface epoch is no longer valid as terminated.
        let interfaces = await interfaceManager.allInterfaces()
        let liveEpochs = Set(interfaces.filter(\.isActive).map(\.epoch.epochToken))
        for (id, epoch) in connectionEpochMap {
            if !liveEpochs.contains(epoch), var rec = activeConnections[id], rec.state == .active {
                rec.state = .terminatedOnRouteChange
                activeConnections[id] = rec
            }
        }
    }

    private func registerConnection(_ record: ConnectionRecord, epochToken: String?) {
        activeConnections[record.id] = record
        if let epochToken {
            connectionEpochMap[record.id] = epochToken
        }
        let limit = max(200, configuration.preferences.maxLogEntries)
        if activeConnections.count > limit {
            let sortedIDs = activeConnections.values.sorted { $0.timestamp < $1.timestamp }.map(\.id)
            for staleID in sortedIDs.prefix(activeConnections.count - limit) {
                activeConnections.removeValue(forKey: staleID)
                connectionEpochMap.removeValue(forKey: staleID)
            }
        }
    }

    private func extractInterfaceAndEpoch(from route: ResolvedRoute) -> (String?, String?) {
        switch route {
        case .direct(let iface): return (iface, nil)
        case .block: return (nil, nil)
        case .vpn(_, let iface, _, let epoch): return (iface, epoch)
        case .interface(let iface, _, let epoch): return (iface, epoch)
        case .proxy(_, let base): return (base, nil)
        case .vpnPlusProxy(_, let iface, _, let epoch, _): return (iface, epoch)
        }
    }
}
