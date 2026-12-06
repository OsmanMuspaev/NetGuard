import Foundation
import NetGuardCore

public struct ConnectionRequest: Sendable, Equatable {
    public let process: ProcessIdentityDescriptor
    public let ancestorProcesses: [ProcessIdentityDescriptor]
    public let destinationHost: String?
    public let destinationIP: String
    public let destinationPort: UInt16
    public let transportProtocol: ProtocolFilter
    public let isIPv6: Bool
    public let isDNSQuery: Bool

    public init(
        process: ProcessIdentityDescriptor,
        ancestorProcesses: [ProcessIdentityDescriptor] = [],
        destinationHost: String? = nil,
        destinationIP: String,
        destinationPort: UInt16,
        transportProtocol: ProtocolFilter = .tcp,
        isIPv6: Bool = false,
        isDNSQuery: Bool = false
    ) {
        self.process = process
        self.ancestorProcesses = ancestorProcesses
        self.destinationHost = destinationHost
        self.destinationIP = destinationIP
        self.destinationPort = destinationPort
        self.transportProtocol = transportProtocol
        self.isIPv6 = isIPv6
        self.isDNSQuery = isDNSQuery
    }
}

public struct NetworkRoutingState: Sendable, Equatable {
    public let vpnProviders: [VPNProviderInfo]
    public let interfaces: [NetworkInterfaceInfo]
    public let primaryDirectInterfaceName: String?
    public let proxyReachability: [UUID: Bool]
    /// Proxy reachability specifically through a given VPN provider ID.
    public let proxyReachabilityViaVPN: [String: Set<UUID>]

    public init(
        vpnProviders: [VPNProviderInfo],
        interfaces: [NetworkInterfaceInfo],
        primaryDirectInterfaceName: String? = "en0",
        proxyReachability: [UUID: Bool] = [:],
        proxyReachabilityViaVPN: [String: Set<UUID>] = [:]
    ) {
        self.vpnProviders = vpnProviders
        self.interfaces = interfaces
        self.primaryDirectInterfaceName = primaryDirectInterfaceName
        self.proxyReachability = proxyReachability
        self.proxyReachabilityViaVPN = proxyReachabilityViaVPN
    }
}

/// Deterministic, Fail-Closed Policy Engine with route-set intersection conflict resolution.
public struct PolicyEvaluator: Sendable {
    public init() {}

    public func evaluate(
        request: ConnectionRequest,
        configuration: AppConfiguration,
        networkState: NetworkRoutingState
    ) -> PolicyDecision {
        // 1. Global kill switch overrides everything except loopback
        if configuration.globalKillSwitchActive && !DomainMatcher.matchCIDR(cidr: "127.0.0.0/8", ip: request.destinationIP) && request.destinationIP != "::1" {
            return PolicyDecision(
                effectivePolicy: .block,
                allowedRoutes: [],
                selectedRoute: .block(reason: "Global Kill Switch is active"),
                decisionReason: "Global Kill Switch is active",
                matchingRules: ["Global Kill Switch"],
                policyVersion: configuration.policyVersion
            )
        }

        var matchingRules: [String] = []
        var constraints: [(source: String, policy: RoutingPolicy)] = []

        // 2. Match Domain Rule Groups (global internet resource protection)
        for group in configuration.domainRuleGroups where group.isEnabled {
            for rule in group.rules {
                if DomainMatcher.matches(
                    rule: rule,
                    host: request.destinationHost,
                    ip: request.destinationIP,
                    port: request.destinationPort,
                    transportProtocol: request.transportProtocol
                ) {
                    let effectiveRulePolicy = rule.policy
                    matchingRules.append("Domain[\(group.name): \(rule.pattern)] -> \(effectiveRulePolicy.displayName)")
                    constraints.append(("Domain[\(group.name)]", effectiveRulePolicy))
                    break
                }
            }
        }

        // 3. Match Browser Profile Policy
        if let profileID = request.process.browserProfileID,
           let profile = configuration.browserProfiles.first(where: { $0.id == profileID }) {
            matchingRules.append("BrowserProfile[\(profile.name)] -> \(profile.policy.displayName)")
            constraints.append(("BrowserProfile[\(profile.name)]", profile.policy))

            // QUIC blocking for protected browser profiles
            if profile.disableQUIC && request.transportProtocol == .udp && request.destinationPort == 443 {
                return PolicyDecision(
                    effectivePolicy: .block,
                    allowedRoutes: [],
                    selectedRoute: .block(reason: "QUIC (UDP/443) disabled for browser profile \(profile.name)"),
                    decisionReason: "QUIC disabled by browser profile isolation settings",
                    matchingRules: matchingRules,
                    policyVersion: configuration.policyVersion
                )
            }
        }

        // 4. Match Application / Process Rule (direct match or child-process inheritance)
        let matchedAppRule = findMatchingApplicationRule(for: request, rules: configuration.applicationRules)
        if let appRule = matchedAppRule {
            matchingRules.append("App[\(appRule.displayName)] -> \(appRule.policy.displayName)")

            // Local network exception check (only when explicitly enabled on the app rule and no stricter domain block)
            if appRule.allowLocalNetwork && DomainMatcher.isPrivateOrLocalIP(request.destinationIP) && constraints.isEmpty {
                let directIface = networkState.primaryDirectInterfaceName ?? "lo0"
                return PolicyDecision(
                    effectivePolicy: .direct,
                    allowedRoutes: [.direct(interfaceName: directIface)],
                    selectedRoute: .direct(interfaceName: directIface),
                    decisionReason: "Local network connection explicitly permitted by app rule",
                    matchingRules: matchingRules,
                    policyVersion: configuration.policyVersion
                )
            }

            // Explicit per-app protocol & IPv6 checks
            if request.transportProtocol == .tcp && !appRule.allowTCP {
                return blockedDecision(reason: "TCP disabled for \(appRule.displayName)", rules: matchingRules, version: configuration.policyVersion)
            }
            if request.transportProtocol == .udp && !appRule.allowUDP {
                return blockedDecision(reason: "UDP disabled for \(appRule.displayName)", rules: matchingRules, version: configuration.policyVersion)
            }
            if request.isIPv6 && appRule.ipVersionPolicy == .ipv4OnlyBlockIPv6 {
                return blockedDecision(reason: "IPv6 blocked by IPv6 leak protection for \(appRule.displayName)", rules: matchingRules, version: configuration.policyVersion)
            }
            if !request.isIPv6 && appRule.ipVersionPolicy == .ipv6Only {
                return blockedDecision(reason: "IPv4 blocked by IPv6-only policy for \(appRule.displayName)", rules: matchingRules, version: configuration.policyVersion)
            }

            // Explicit per-app denied domains always win
            if appRule.deniedDomains.contains(where: { DomainMatcher.matchesDomainString(pattern: $0, host: request.destinationHost) }) {
                return blockedDecision(reason: "Destination explicitly denied by \(appRule.displayName) rule", rules: matchingRules, version: configuration.policyVersion)
            }

            // If allowedDomains is non-empty, destination must match one of them
            if !appRule.allowedDomains.isEmpty,
               !appRule.allowedDomains.contains(where: { DomainMatcher.matchesDomainString(pattern: $0, host: request.destinationHost) }) {
                return blockedDecision(reason: "Destination not in allowed domain list for \(appRule.displayName)", rules: matchingRules, version: configuration.policyVersion)
            }

            constraints.append(("App[\(appRule.displayName)]", appRule.policy))
        }

        // 5. Fallback to Default Policy if no specific rule matched
        if constraints.isEmpty {
            let defPolicy = configuration.preferences.defaultPolicy
            matchingRules.append("Default -> \(defPolicy.displayName)")
            constraints.append(("Default", defPolicy))
        }

        // 6. Explicit Block anywhere immediately wins (Deny overrides Allow)
        if let blockConstraint = constraints.first(where: { $0.policy == .block }) {
            return blockedDecision(
                reason: "Explicitly blocked by \(blockConstraint.source)",
                rules: matchingRules,
                version: configuration.policyVersion
            )
        }

        // 7. Resolve each constraint into concrete verified routes and intersect them.
        // A permissive `.direct` rule on an app must NEVER weaken a stricter domain policy.
        let strictConstraints = constraints.filter { $0.policy != .direct }
        let effectiveConstraints = strictConstraints.isEmpty ? constraints : strictConstraints

        var intersectedRoutes: [ResolvedRoute]?
        var failureReasons: [String] = []

        for (source, policy) in effectiveConstraints {
            let resolved = resolveRoutes(
                for: policy,
                configuration: configuration,
                networkState: networkState,
                isUDP: request.transportProtocol == .udp
            )
            if resolved.routes.isEmpty {
                failureReasons.append("\(source): \(resolved.reason)")
                intersectedRoutes = []
                break
            }
            if let existing = intersectedRoutes {
                let next = intersectRouteSets(existing, resolved.routes)
                if next.isEmpty {
                    failureReasons.append("Policy conflict between \(effectiveConstraints.map(\.source).joined(separator: " and ")): no common verified route")
                }
                intersectedRoutes = next
            } else {
                intersectedRoutes = resolved.routes
            }
        }

        let finalRoutes = intersectedRoutes ?? []
        guard let selected = finalRoutes.first else {
            let reason = failureReasons.first ?? "No verified route satisfies active policies (Fail-Closed)"
            return PolicyDecision(
                effectivePolicy: effectiveConstraints.first?.policy ?? .block,
                allowedRoutes: [],
                selectedRoute: .block(reason: reason),
                decisionReason: reason,
                matchingRules: matchingRules,
                policyVersion: configuration.policyVersion
            )
        }

        return PolicyDecision(
            effectivePolicy: effectiveConstraints.first?.policy ?? .direct,
            allowedRoutes: finalRoutes,
            selectedRoute: selected,
            decisionReason: "Route verified and approved under \(effectiveConstraints.map(\.source).joined(separator: " ∩ "))",
            matchingRules: matchingRules,
            policyVersion: configuration.policyVersion
        )
    }

    // MARK: - Rule Matching

    private func findMatchingApplicationRule(
        for request: ConnectionRequest,
        rules: [ApplicationRule]
    ) -> ApplicationRule? {
        let enabledRules = rules.filter(\.isEnabled)
        if let direct = enabledRules.first(where: { matchesProcess(rule: $0, process: request.process) }) {
            return direct
        }
        // Check parent ancestry for child process inheritance
        for ancestor in request.ancestorProcesses {
            if let inherited = enabledRules.first(where: { $0.protectChildProcesses && matchesProcess(rule: $0, process: ancestor) }) {
                return inherited
            }
        }
        return nil
    }

    private func matchesProcess(rule: ApplicationRule, process: ProcessIdentityDescriptor) -> Bool {
        if let ruleBundle = rule.bundleID, !ruleBundle.isEmpty,
           let procBundle = process.bundleID,
           ruleBundle.caseInsensitiveCompare(procBundle) == .orderedSame {
            if let ruleTeam = rule.teamID, !ruleTeam.isEmpty, let procTeam = process.teamID, ruleTeam != procTeam {
                return false
            }
            return true
        }
        if let ruleSign = rule.signingIdentifier, !ruleSign.isEmpty,
           let procSign = process.signingIdentifier,
           ruleSign == procSign {
            if let ruleTeam = rule.teamID, !ruleTeam.isEmpty, let procTeam = process.teamID, ruleTeam != procTeam {
                return false
            }
            return true
        }
        if let rulePath = rule.executablePath, !rulePath.isEmpty {
            let normalizedRule = URL(fileURLWithPath: rulePath).resolvingSymlinksInPath().path
            let normalizedProc = URL(fileURLWithPath: process.executablePath).resolvingSymlinksInPath().path
            if normalizedRule == normalizedProc {
                return true
            }
        }
        return false
    }

    // MARK: - Concrete Route Resolution

    private func resolveRoutes(
        for policy: RoutingPolicy,
        configuration: AppConfiguration,
        networkState: NetworkRoutingState,
        isUDP: Bool
    ) -> (routes: [ResolvedRoute], reason: String) {
        switch policy {
        case .direct:
            guard let iface = networkState.primaryDirectInterfaceName else {
                return ([], "No active physical network interface")
            }
            return ([.direct(interfaceName: iface)], "Direct route permitted")

        case .block:
            return ([], "Blocked by policy")

        case .anyTrustedVPN:
            let routes = verifiedTrustedVPNRoutes(
                trustedIDs: configuration.trustedVPNProviderIDs,
                networkState: networkState
            )
            if routes.isEmpty {
                return ([], "No verified trusted VPN is currently connected")
            }
            return (routes, "Verified trusted VPN available")

        case .specificVPN(let providerID):
            guard let route = verifiedVPNRoute(providerID: providerID, networkState: networkState) else {
                return ([], "Required VPN '\(providerID)' is disconnected, unverified, or ambiguous")
            }
            return ([route], "Verified specific VPN '\(providerID)'")

        case .vpnGroup(let groupID):
            guard let group = configuration.vpnGroups.first(where: { $0.id == groupID }) else {
                return ([], "VPN group \(groupID) not found")
            }
            let routes = group.allowedProviderIDs.compactMap {
                verifiedVPNRoute(providerID: $0, networkState: networkState)
            }
            if !routes.isEmpty {
                return (routes, "Verified VPN in group '\(group.name)'")
            }
            if group.allowFallbackToDirect, let iface = networkState.primaryDirectInterfaceName {
                return ([.direct(interfaceName: iface)], "Group explicitly permits direct fallback")
            }
            return ([], "No verified VPN in group '\(group.name)' is connected")

        case .priorityRouting(let steps):
            for step in steps {
                switch step {
                case .vpn(let providerID):
                    if let route = verifiedVPNRoute(providerID: providerID, networkState: networkState) {
                        return ([route], "Priority step matched VPN '\(providerID)'")
                    }
                case .anyTrustedVPN:
                    let routes = verifiedTrustedVPNRoutes(trustedIDs: configuration.trustedVPNProviderIDs, networkState: networkState)
                    if !routes.isEmpty {
                        return (routes, "Priority step matched trusted VPN")
                    }
                case .proxy(let proxyID):
                    let res = resolveProxyOnly(proxyID: proxyID, configuration: configuration, networkState: networkState, isUDP: isUDP)
                    if !res.routes.isEmpty { return res }
                case .vpnPlusProxy(let vpnID, let proxyID):
                    let res = resolveVPNPlusProxy(vpnProviderID: vpnID, proxyID: proxyID, configuration: configuration, networkState: networkState, isUDP: isUDP)
                    if !res.routes.isEmpty { return res }
                case .interface(let name):
                    let res = resolveSpecificInterface(name: name, expectedEpoch: nil, networkState: networkState)
                    if !res.routes.isEmpty { return res }
                case .block:
                    return ([], "Reached Block step in priority routing")
                case .direct:
                    if let iface = networkState.primaryDirectInterfaceName {
                        return ([.direct(interfaceName: iface)], "Priority step explicitly permitted Direct")
                    }
                }
            }
            return ([], "All priority routing steps exhausted (Fail-Closed)")

        case .specificInterface(let interfaceName, let expectedEpoch):
            return resolveSpecificInterface(name: interfaceName, expectedEpoch: expectedEpoch, networkState: networkState)

        case .proxyOnly(let proxyID):
            return resolveProxyOnly(proxyID: proxyID, configuration: configuration, networkState: networkState, isUDP: isUDP)

        case .vpnPlusProxy(let vpnProviderID, let proxyID):
            return resolveVPNPlusProxy(vpnProviderID: vpnProviderID, proxyID: proxyID, configuration: configuration, networkState: networkState, isUDP: isUDP)

        case .customRoute(let identifier, _):
            return ([], "Custom route '\(identifier)' has no verified transport handler")
        }
    }

    private func verifiedTrustedVPNRoutes(
        trustedIDs: Set<String>,
        networkState: NetworkRoutingState
    ) -> [ResolvedRoute] {
        networkState.vpnProviders.compactMap { provider in
            guard trustedIDs.contains(provider.id) else { return nil }
            return routeFromProvider(provider, networkState: networkState)
        }
    }

    private func verifiedVPNRoute(
        providerID: String,
        networkState: NetworkRoutingState
    ) -> ResolvedRoute? {
        guard let provider = networkState.vpnProviders.first(where: { $0.id == providerID }) else {
            return nil
        }
        return routeFromProvider(provider, networkState: networkState)
    }

    private func routeFromProvider(_ provider: VPNProviderInfo, networkState: NetworkRoutingState) -> ResolvedRoute? {
        guard provider.isUsableForProtectedTraffic,
              let ifaceName = provider.interfaceName,
              let liveIface = networkState.interfaces.first(where: { $0.name == ifaceName && $0.isActive && $0.hasRoute }) else {
            return nil
        }
        // Reject stale interface epoch reuse
        if let providerEpoch = provider.epoch, !providerEpoch.matchesIdentity(of: liveIface.epoch) {
            return nil
        }
        return .vpn(
            providerID: provider.id,
            interfaceName: liveIface.name,
            interfaceIndex: liveIface.index,
            epochToken: liveIface.epoch.epochToken
        )
    }

    private func resolveSpecificInterface(
        name: String,
        expectedEpoch: String?,
        networkState: NetworkRoutingState
    ) -> (routes: [ResolvedRoute], reason: String) {
        guard let live = networkState.interfaces.first(where: { $0.name == name && $0.isActive && $0.hasRoute }) else {
            return ([], "Interface '\(name)' is unavailable or inactive")
        }
        if let expected = expectedEpoch, live.epoch.epochToken != expected {
            return ([], "Interface '\(name)' identity changed (stale epoch rejected)")
        }
        return ([.interface(interfaceName: live.name, interfaceIndex: live.index, epochToken: live.epoch.epochToken)], "Verified interface '\(name)'")
    }

    private func resolveProxyOnly(
        proxyID: UUID,
        configuration: AppConfiguration,
        networkState: NetworkRoutingState,
        isUDP: Bool
    ) -> (routes: [ResolvedRoute], reason: String) {
        guard let proxy = configuration.proxies.first(where: { $0.id == proxyID }) else {
            return ([], "Proxy \(proxyID) not found")
        }
        if isUDP && !proxy.supportsUDP {
            return ([], "Proxy '\(proxy.name)' does not support UDP (direct UDP fallback forbidden)")
        }
        // If proxy itself requires a base VPN, enforce VPN + Proxy
        if let baseVPN = proxy.requiredBaseVPNProviderID {
            return resolveVPNPlusProxy(vpnProviderID: baseVPN, proxyID: proxyID, configuration: configuration, networkState: networkState, isUDP: isUDP)
        }
        guard networkState.proxyReachability[proxyID] == true else {
            return ([], "Proxy '\(proxy.name)' is unreachable")
        }
        return ([.proxy(proxyID: proxyID, baseInterfaceName: networkState.primaryDirectInterfaceName)], "Verified proxy '\(proxy.name)'")
    }

    private func resolveVPNPlusProxy(
        vpnProviderID: String?,
        proxyID: UUID,
        configuration: AppConfiguration,
        networkState: NetworkRoutingState,
        isUDP: Bool
    ) -> (routes: [ResolvedRoute], reason: String) {
        guard let proxy = configuration.proxies.first(where: { $0.id == proxyID }) else {
            return ([], "Proxy \(proxyID) not found")
        }
        if isUDP && !proxy.supportsUDP {
            return ([], "Proxy '\(proxy.name)' does not support UDP (direct UDP fallback forbidden)")
        }

        let candidateVPNRoutes: [ResolvedRoute]
        if let specificVPN = vpnProviderID {
            candidateVPNRoutes = verifiedVPNRoute(providerID: specificVPN, networkState: networkState).map { [$0] } ?? []
        } else {
            candidateVPNRoutes = verifiedTrustedVPNRoutes(trustedIDs: configuration.trustedVPNProviderIDs, networkState: networkState)
        }

        guard !candidateVPNRoutes.isEmpty else {
            return ([], "Required VPN for VPN + Proxy chain is unavailable or unverified")
        }

        var chainRoutes: [ResolvedRoute] = []
        for vpnRoute in candidateVPNRoutes {
            if case let .vpn(providerID, ifaceName, ifaceIndex, epochToken) = vpnRoute {
                // Proxy MUST be verified reachable via this VPN (never fall back to physical interface!)
                let reachableViaThisVPN = networkState.proxyReachabilityViaVPN[providerID]?.contains(proxyID) ?? false
                if reachableViaThisVPN {
                    chainRoutes.append(.vpnPlusProxy(
                        providerID: providerID,
                        interfaceName: ifaceName,
                        interfaceIndex: ifaceIndex,
                        epochToken: epochToken,
                        proxyID: proxyID
                    ))
                }
            }
        }

        if chainRoutes.isEmpty {
            return ([], "Proxy '\(proxy.name)' is not reachable through the required VPN (direct physical access forbidden)")
        }
        return (chainRoutes, "Verified VPN + Proxy chain")
    }

    private func blockedDecision(reason: String, rules: [String], version: Int) -> PolicyDecision {
        PolicyDecision(
            effectivePolicy: .block,
            allowedRoutes: [],
            selectedRoute: .block(reason: reason),
            decisionReason: reason,
            matchingRules: rules,
            policyVersion: version
        )
    }

    /// Intersects two route sets with refinement awareness:
    /// a `vpnPlusProxy(P, proxy)` route satisfies a `vpn(P)` requirement and preserves the stricter `vpnPlusProxy` route.
    private func intersectRouteSets(_ lhs: [ResolvedRoute], _ rhs: [ResolvedRoute]) -> [ResolvedRoute] {
        var result: [ResolvedRoute] = []
        for a in lhs {
            for b in rhs {
                if a == b {
                    if !result.contains(a) { result.append(a) }
                } else if case let .vpn(pA, iA, idxA, epA) = a,
                          case let .vpnPlusProxy(pB, iB, idxB, epB, _) = b,
                          pA == pB && iA == iB && idxA == idxB && epA == epB {
                    if !result.contains(b) { result.append(b) }
                } else if case let .vpnPlusProxy(pA, iA, idxA, epA, _) = a,
                          case let .vpn(pB, iB, idxB, epB) = b,
                          pA == pB && iA == iB && idxA == idxB && epA == epB {
                    if !result.contains(a) { result.append(a) }
                }
            }
        }
        return result
    }
}
