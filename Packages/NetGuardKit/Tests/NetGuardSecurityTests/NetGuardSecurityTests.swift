import Foundation
import Testing
@testable import NetGuardCore
@testable import PolicyEngine
@testable import InterfaceManager
@testable import VPNDiscovery
@testable import RouteEngine
@testable import SecureStorage

/// Automated Security & Leak Test Suite covering Scenarios A through M.
@Suite("NetGuard Fail-Closed Security & Leak Scenarios")
struct NetGuardSecurityTests {
    private func makeInterface(_ name: String, index: UInt32, type: InterfaceType, ipv4: String?, mtu: Int = 1420, owner: String? = nil) -> NetworkInterfaceInfo {
        NetworkInterfaceInfo(
            name: name,
            displayName: name,
            type: type,
            index: index,
            isUp: true,
            isRunning: true,
            isPointToPoint: type == .vpnTunnel,
            ipv4Addresses: ipv4.map { [$0] } ?? [],
            mtu: mtu,
            hasRoute: ipv4 != nil,
            associatedVPNProviderID: owner,
            trustStatus: owner != nil ? .trusted : .unverified
        )
    }

    private func makeVerifiedVPN(id: String, name: String, iface: NetworkInterfaceInfo, trusted: Bool = true) -> VPNProviderInfo {
        VPNProviderInfo(
            id: id,
            name: name,
            isInstalled: true,
            isAppRunning: true,
            connectionStatus: .connected,
            interfaceName: iface.name,
            interfaceIndex: iface.index,
            tunnelMode: .utun,
            ipv4Address: iface.ipv4Addresses.first,
            routeReachable: true,
            verificationStatus: .verified,
            isTrusted: trusted,
            epoch: iface.epoch
        )
    }

    private func makeProcess(bundleID: String, pid: Int32 = 1001, browserProfileID: UUID? = nil) -> ProcessIdentityDescriptor {
        ProcessIdentityDescriptor(
            pid: pid,
            bundleID: bundleID,
            executablePath: "/Applications/\(bundleID).app/Contents/MacOS/App",
            signingIdentifier: bundleID,
            browserProfileID: browserProfileID
        )
    }

    @Test("Scenario A — Specific VPN: Claude Code requires AmneziaVPN Only; blocks when Amnezia disconnects even if Happ is active")
    func scenarioA_SpecificVPN() {
        let evaluator = PolicyEvaluator()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")
        let utun5 = makeInterface("utun5", index: 33, type: .vpnTunnel, ipv4: "10.9.0.2", owner: "happ")
        let happ = makeVerifiedVPN(id: "happ", name: "Happ", iface: utun5)

        var config = BuiltInRulePacks.defaultConfiguration()
        config.trustedVPNProviderIDs = ["amnezia", "happ"]
        config.applicationRules = [
            ApplicationRule(displayName: "Claude Code", bundleID: "com.anthropic.claudecode", policy: .specificVPN(providerID: "amnezia"))
        ]

        let state = NetworkRoutingState(vpnProviders: [happ], interfaces: [en0, utun5], primaryDirectInterfaceName: "en0")
        let req = ConnectionRequest(process: makeProcess(bundleID: "com.anthropic.claudecode"), destinationHost: "api.anthropic.com", destinationIP: "160.79.104.10", destinationPort: 443)

        let decision = evaluator.evaluate(request: req, configuration: config, networkState: state)
        #expect(decision.isBlocked)
    }

    @Test("Scenario B — Any Trusted VPN: Codex fails over from Amnezia to Happ, and blocks when both disconnect")
    func scenarioB_AnyTrustedVPN() {
        let evaluator = PolicyEvaluator()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")
        let utun5 = makeInterface("utun5", index: 33, type: .vpnTunnel, ipv4: "10.9.0.2", owner: "happ")
        let happ = makeVerifiedVPN(id: "happ", name: "Happ", iface: utun5)

        var config = BuiltInRulePacks.defaultConfiguration()
        config.trustedVPNProviderIDs = ["amnezia", "happ"]
        config.applicationRules = [
            ApplicationRule(displayName: "Codex", bundleID: "com.openai.codex", policy: .anyTrustedVPN)
        ]

        let req = ConnectionRequest(process: makeProcess(bundleID: "com.openai.codex"), destinationHost: "api.openai.com", destinationIP: "104.18.7.192", destinationPort: 443)

        // Happ active -> allowed via Happ
        let stateWithHapp = NetworkRoutingState(vpnProviders: [happ], interfaces: [en0, utun5], primaryDirectInterfaceName: "en0")
        let decision1 = evaluator.evaluate(request: req, configuration: config, networkState: stateWithHapp)
        #expect(!decision1.isBlocked)
        if case .vpn(let id, _, _, _) = decision1.selectedRoute {
            #expect(id == "happ")
        } else {
            Issue.record("Expected Happ VPN route")
        }

        // Both disconnected -> strictly blocked (no Direct fallback!)
        let stateNoVPN = NetworkRoutingState(vpnProviders: [], interfaces: [en0], primaryDirectInterfaceName: "en0")
        let decision2 = evaluator.evaluate(request: req, configuration: config, networkState: stateNoVPN)
        #expect(decision2.isBlocked)
    }

    @Test("Scenario C & M — VPN + Proxy: blocks when proxy is unreachable via required VPN even if reachable directly")
    func scenarioCAndM_VPNPlusProxy() {
        let evaluator = PolicyEvaluator()
        let proxyID = UUID()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")
        let utun4 = makeInterface("utun4", index: 32, type: .vpnTunnel, ipv4: "10.8.1.250", owner: "amnezia")
        let amnezia = makeVerifiedVPN(id: "amnezia", name: "AmneziaVPN", iface: utun4)

        var config = BuiltInRulePacks.defaultConfiguration()
        config.trustedVPNProviderIDs = ["amnezia"]
        config.proxies = [ProxyConfig(id: proxyID, name: "US SOCKS5", type: .socks5, host: "203.0.113.10", port: 1080, requiredBaseVPNProviderID: "amnezia")]
        config.applicationRules = [
            ApplicationRule(displayName: "Antigravity", bundleID: "com.google.antigravity", policy: .vpnPlusProxy(vpnProviderID: "amnezia", proxyID: proxyID))
        ]

        let req = ConnectionRequest(process: makeProcess(bundleID: "com.google.antigravity"), destinationHost: "generativelanguage.googleapis.com", destinationIP: "142.250.185.74", destinationPort: 443)

        // Proxy reachable directly on en0, NOT via amnezia -> MUST BLOCK!
        let stateDirectOnly = NetworkRoutingState(
            vpnProviders: [amnezia],
            interfaces: [en0, utun4],
            primaryDirectInterfaceName: "en0",
            proxyReachability: [proxyID: true],
            proxyReachabilityViaVPN: [:]
        )
        let blocked = evaluator.evaluate(request: req, configuration: config, networkState: stateDirectOnly)
        #expect(blocked.isBlocked)

        // Proxy verified reachable via amnezia -> ALLOWED as VPN + Proxy chain
        let stateViaVPN = NetworkRoutingState(
            vpnProviders: [amnezia],
            interfaces: [en0, utun4],
            primaryDirectInterfaceName: "en0",
            proxyReachability: [proxyID: true],
            proxyReachabilityViaVPN: ["amnezia": [proxyID]]
        )
        let allowed = evaluator.evaluate(request: req, configuration: config, networkState: stateViaVPN)
        #expect(!allowed.isBlocked)
        if case .vpnPlusProxy(let vpnID, _, _, _, let pID) = allowed.selectedRoute {
            #expect(vpnID == "amnezia")
            #expect(pID == proxyID)
        } else {
            Issue.record("Expected vpnPlusProxy route")
        }
    }

    @Test("Scenario D — Browser Isolation: Chrome AI blocked when VPN down while Chrome Personal continues Direct")
    func scenarioD_BrowserIsolation() {
        let evaluator = PolicyEvaluator()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")
        let aiProfileID = UUID()
        let personalProfileID = UUID()

        var config = BuiltInRulePacks.defaultConfiguration()
        config.domainRuleGroups = [] // isolate browser profile policy behavior
        config.browserProfiles = [
            BrowserProfileConfig(id: aiProfileID, name: "Chrome AI", userDataDirectory: "/tmp/ai", policy: .specificVPN(providerID: "amnezia")),
            BrowserProfileConfig(id: personalProfileID, name: "Chrome Personal", userDataDirectory: "/tmp/personal", policy: .direct)
        ]

        let stateNoVPN = NetworkRoutingState(vpnProviders: [], interfaces: [en0], primaryDirectInterfaceName: "en0")

        let aiReq = ConnectionRequest(process: makeProcess(bundleID: "com.google.Chrome", pid: 2001, browserProfileID: aiProfileID), destinationHost: "example.com", destinationIP: "93.184.216.34", destinationPort: 443)
        let personalReq = ConnectionRequest(process: makeProcess(bundleID: "com.google.Chrome", pid: 2002, browserProfileID: personalProfileID), destinationHost: "example.com", destinationIP: "93.184.216.34", destinationPort: 443)

        #expect(evaluator.evaluate(request: aiReq, configuration: config, networkState: stateNoVPN).isBlocked)
        #expect(evaluator.evaluate(request: personalReq, configuration: config, networkState: stateNoVPN).selectedRoute.isDirect)

        // QUIC (UDP/443) is blocked for protected Chrome AI even if VPN is up
        let utun4 = makeInterface("utun4", index: 32, type: .vpnTunnel, ipv4: "10.8.1.250", owner: "amnezia")
        let amnezia = makeVerifiedVPN(id: "amnezia", name: "AmneziaVPN", iface: utun4)
        let stateWithVPN = NetworkRoutingState(vpnProviders: [amnezia], interfaces: [en0, utun4], primaryDirectInterfaceName: "en0")
        let quicReq = ConnectionRequest(process: makeProcess(bundleID: "com.google.Chrome", pid: 2001, browserProfileID: aiProfileID), destinationHost: "example.com", destinationIP: "93.184.216.34", destinationPort: 443, transportProtocol: .udp)
        #expect(evaluator.evaluate(request: quicReq, configuration: config, networkState: stateWithVPN).isBlocked)
    }

    @Test("Scenario F — Interface Reuse: utun4 reassigned from AmneziaVPN to another VPN invalidates stale epoch")
    func scenarioF_InterfaceReuse() {
        let evaluator = PolicyEvaluator()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")
        let oldUtun4 = makeInterface("utun4", index: 32, type: .vpnTunnel, ipv4: "10.8.1.250", mtu: 1376, owner: "amnezia")
        // Another VPN acquires utun4 with a different IP/MTU/owner -> new RouteEpoch!
        let reusedUtun4 = makeInterface("utun4", index: 32, type: .vpnTunnel, ipv4: "10.99.0.5", mtu: 1420, owner: "other-vpn")

        let staleAmnezia = makeVerifiedVPN(id: "amnezia", name: "AmneziaVPN", iface: oldUtun4)

        var config = BuiltInRulePacks.defaultConfiguration()
        config.trustedVPNProviderIDs = ["amnezia"]
        config.applicationRules = [
            ApplicationRule(displayName: "Claude", bundleID: "com.anthropic.claudefordesktop", policy: .specificVPN(providerID: "amnezia"))
        ]

        let state = NetworkRoutingState(vpnProviders: [staleAmnezia], interfaces: [en0, reusedUtun4], primaryDirectInterfaceName: "en0")
        let req = ConnectionRequest(process: makeProcess(bundleID: "com.anthropic.claudefordesktop"), destinationHost: "claude.ai", destinationIP: "160.79.104.10", destinationPort: 443)

        let decision = evaluator.evaluate(request: req, configuration: config, networkState: state)
        #expect(decision.isBlocked)
    }

    @Test("Scenario I — IPv6 Leak Protection blocks IPv6 for protected apps")
    func scenarioI_IPv6Protection() {
        let evaluator = PolicyEvaluator()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")
        let utun4 = makeInterface("utun4", index: 32, type: .vpnTunnel, ipv4: "10.8.1.250", owner: "amnezia")
        let amnezia = makeVerifiedVPN(id: "amnezia", name: "AmneziaVPN", iface: utun4)

        var config = BuiltInRulePacks.defaultConfiguration()
        config.trustedVPNProviderIDs = ["amnezia"]
        config.applicationRules = [
            ApplicationRule(displayName: "Claude", bundleID: "com.anthropic.claudefordesktop", policy: .specificVPN(providerID: "amnezia"), ipVersionPolicy: .ipv4OnlyBlockIPv6)
        ]

        let state = NetworkRoutingState(vpnProviders: [amnezia], interfaces: [en0, utun4], primaryDirectInterfaceName: "en0")
        let req = ConnectionRequest(process: makeProcess(bundleID: "com.anthropic.claudefordesktop"), destinationHost: "claude.ai", destinationIP: "2606:4700::1", destinationPort: 443, isIPv6: true)
        #expect(evaluator.evaluate(request: req, configuration: config, networkState: state).isBlocked)
    }

    @Test("Scenario K — Conflicting Policies: App allows Happ only, Domain allows AmneziaVPN only -> Block")
    func scenarioK_ConflictingPolicies() {
        let evaluator = PolicyEvaluator()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")
        let utun4 = makeInterface("utun4", index: 32, type: .vpnTunnel, ipv4: "10.8.1.250", owner: "amnezia")
        let utun5 = makeInterface("utun5", index: 33, type: .vpnTunnel, ipv4: "10.9.0.2", owner: "happ")
        let amnezia = makeVerifiedVPN(id: "amnezia", name: "AmneziaVPN", iface: utun4)
        let happ = makeVerifiedVPN(id: "happ", name: "Happ", iface: utun5)

        var config = BuiltInRulePacks.defaultConfiguration()
        config.trustedVPNProviderIDs = ["amnezia", "happ"]
        config.applicationRules = [
            ApplicationRule(displayName: "Browser", bundleID: "com.google.Chrome", policy: .specificVPN(providerID: "happ"))
        ]
        config.domainRuleGroups = [
            DomainRuleGroup(
                name: "Strict Anthropic",
                policy: .specificVPN(providerID: "amnezia"),
                rules: [DomainRule(pattern: "claude.ai", matchType: .exactDomain, policy: .specificVPN(providerID: "amnezia"))]
            )
        ]

        let state = NetworkRoutingState(vpnProviders: [amnezia, happ], interfaces: [en0, utun4, utun5], primaryDirectInterfaceName: "en0")
        let req = ConnectionRequest(process: makeProcess(bundleID: "com.google.Chrome"), destinationHost: "claude.ai", destinationIP: "160.79.104.10", destinationPort: 443)

        let decision = evaluator.evaluate(request: req, configuration: config, networkState: state)
        #expect(decision.isBlocked)
        #expect(decision.decisionReason.lowercased().contains("conflict"))
    }

    @Test("Scenario L — Unverified VPN: unknown utun is never automatically trusted")
    func scenarioL_UnverifiedVPN() {
        let evaluator = PolicyEvaluator()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")
        let utun9 = makeInterface("utun9", index: 40, type: .vpnTunnel, ipv4: "10.77.0.2", owner: nil)
        let unknownVPN = VPNProviderInfo(
            id: "unknown-utun9",
            name: "Unknown Tunnel",
            connectionStatus: .connected,
            interfaceName: "utun9",
            interfaceIndex: 40,
            routeReachable: true,
            verificationStatus: .unverified,
            isTrusted: false,
            epoch: utun9.epoch
        )

        var config = BuiltInRulePacks.defaultConfiguration()
        config.trustedVPNProviderIDs = ["amnezia"]
        config.applicationRules = [
            ApplicationRule(displayName: "Codex", bundleID: "com.openai.codex", policy: .anyTrustedVPN)
        ]

        let state = NetworkRoutingState(vpnProviders: [unknownVPN], interfaces: [en0, utun9], primaryDirectInterfaceName: "en0")
        let req = ConnectionRequest(process: makeProcess(bundleID: "com.openai.codex"), destinationHost: "api.openai.com", destinationIP: "104.18.7.192", destinationPort: 443)

        #expect(evaluator.evaluate(request: req, configuration: config, networkState: state).isBlocked)
    }

    @Test("Child Process Inheritance: node child of protected IDE inherits parent policy")
    func childProcessInheritance() {
        let evaluator = PolicyEvaluator()
        let en0 = makeInterface("en0", index: 12, type: .wifi, ipv4: "192.168.1.73")

        var config = BuiltInRulePacks.defaultConfiguration()
        config.domainRuleGroups = []
        config.applicationRules = [
            ApplicationRule(displayName: "Cursor", bundleID: "com.todesktop.cursor", policy: .specificVPN(providerID: "amnezia"), protectChildProcesses: true)
        ]

        let parent = makeProcess(bundleID: "com.todesktop.cursor", pid: 500)
        let childNode = ProcessIdentityDescriptor(pid: 501, parentPID: 500, bundleID: nil, executablePath: "/opt/homebrew/bin/node")
        let req = ConnectionRequest(process: childNode, ancestorProcesses: [parent], destinationHost: "example.com", destinationIP: "93.184.216.34", destinationPort: 443)

        let state = NetworkRoutingState(vpnProviders: [], interfaces: [en0], primaryDirectInterfaceName: "en0")
        #expect(evaluator.evaluate(request: req, configuration: config, networkState: state).isBlocked)
    }
}
