import Foundation
import Testing
@testable import NetGuardCore
@testable import PolicyEngine

private func iface(_ name: String, _ idx: UInt32, ip: String, type: InterfaceType = .vpnTunnel) -> NetworkInterfaceInfo {
    NetworkInterfaceInfo(name: name, displayName: name, type: type, index: idx, isUp: true, isRunning: true,
                         isPointToPoint: type == .vpnTunnel, ipv4Addresses: [ip], mtu: 1400, hasRoute: true)
}

private func vpn(_ id: String, _ i: NetworkInterfaceInfo?) -> VPNProviderInfo {
    VPNProviderInfo(id: id, name: id, isInstalled: true, isAppRunning: i != nil,
                    connectionStatus: i != nil ? .connected : .disconnected,
                    interfaceName: i?.name, interfaceIndex: i?.index, tunnelMode: .utun,
                    routeReachable: i != nil,
                    verificationStatus: i != nil ? .verified : .disconnected,
                    isTrusted: true, epoch: i?.epoch)
}

private func proc(_ bundle: String) -> ProcessIdentityDescriptor {
    ProcessIdentityDescriptor(pid: 1, bundleID: bundle, executablePath: "/Applications/X.app/X", signingIdentifier: bundle)
}

private func decide(_ policy: RoutingPolicy, cfgEdit: (inout AppConfiguration) -> Void = { _ in },
                    state: NetworkRoutingState, udp: Bool = false) -> PolicyDecision {
    var cfg = AppConfiguration()
    cfg.trustedVPNProviderIDs = ["a", "b"]
    cfg.applicationRules = [ApplicationRule(displayName: "App", bundleID: "x.app", policy: policy)]
    cfg.domainRuleGroups = []
    cfgEdit(&cfg)
    return PolicyEvaluator().evaluate(
        request: ConnectionRequest(process: proc("x.app"), destinationHost: "example.com", destinationIP: "93.184.216.34",
                                   destinationPort: 443, transportProtocol: udp ? .udp : .tcp),
        configuration: cfg, networkState: state)
}

@Suite("All policy types")
struct PolicyTypeTests {
    let en0 = iface("en0", 12, ip: "192.168.1.5", type: .wifi)
    let u4 = iface("utun4", 32, ip: "10.8.0.2")
    let u5 = iface("utun5", 33, ip: "10.9.0.2")

    func state(_ vpns: [VPNProviderInfo], _ ifs: [NetworkInterfaceInfo], proxyOK: [UUID: Bool] = [:],
               viaVPN: [String: Set<UUID>] = [:]) -> NetworkRoutingState {
        NetworkRoutingState(vpnProviders: vpns, interfaces: [en0] + ifs, primaryDirectInterfaceName: "en0",
                            proxyReachability: proxyOK, proxyReachabilityViaVPN: viaVPN)
    }

    @Test("Direct goes direct; Block blocks")
    func directAndBlock() {
        #expect(decide(.direct, state: state([], [])).selectedRoute.isDirect)
        #expect(decide(.block, state: state([vpn("a", u4)], [u4])).isBlocked)
    }

    @Test("VPN group picks any verified member and never falls to direct")
    func vpnGroup() {
        let g = VPNGroup(name: "g", allowedProviderIDs: ["a", "b"])
        let up = decide(.vpnGroup(groupID: g.id), cfgEdit: { $0.vpnGroups = [g] }, state: state([vpn("a", nil), vpn("b", u5)], [u5]))
        if case .vpn(let id, _, _, _) = up.selectedRoute { #expect(id == "b") } else { Issue.record("expected vpn") }
        let down = decide(.vpnGroup(groupID: g.id), cfgEdit: { $0.vpnGroups = [g] }, state: state([vpn("a", nil), vpn("b", nil)], []))
        #expect(down.isBlocked)
    }

    @Test("Priority routing takes the first available step and never skips to direct implicitly")
    func priority() {
        let steps: [PriorityRouteStep] = [.vpn(providerID: "a"), .vpn(providerID: "b"), .block]
        let second = decide(.priorityRouting(steps: steps), state: state([vpn("a", nil), vpn("b", u5)], [u5]))
        if case .vpn(let id, _, _, _) = second.selectedRoute { #expect(id == "b") } else { Issue.record("expected b") }
        let none = decide(.priorityRouting(steps: steps), state: state([vpn("a", nil), vpn("b", nil)], []))
        #expect(none.isBlocked)
    }

    @Test("Specific interface requires matching epoch")
    func specificInterface() {
        let ok = decide(.specificInterface(interfaceName: "utun4", expectedEpochToken: u4.epoch.epochToken), state: state([], [u4]))
        #expect(!ok.isBlocked)
        let stale = decide(.specificInterface(interfaceName: "utun4", expectedEpochToken: "old"), state: state([], [u4]))
        #expect(stale.isBlocked)
        let gone = decide(.specificInterface(interfaceName: "utun4", expectedEpochToken: nil), state: state([], []))
        #expect(gone.isBlocked)
    }

    @Test("Proxy only: blocks when unreachable, UDP blocked when proxy lacks UDP")
    func proxyOnly() {
        let p = ProxyConfig(name: "p", host: "203.0.113.1", port: 1080)
        let edit: (inout AppConfiguration) -> Void = { $0.proxies = [p] }
        #expect(decide(.proxyOnly(proxyID: p.id), cfgEdit: edit, state: state([], [], proxyOK: [p.id: true])).selectedRoute != .block(reason: ""))
        #expect(!decide(.proxyOnly(proxyID: p.id), cfgEdit: edit, state: state([], [], proxyOK: [p.id: true])).isBlocked)
        #expect(decide(.proxyOnly(proxyID: p.id), cfgEdit: edit, state: state([], [], proxyOK: [p.id: false])).isBlocked)
        #expect(decide(.proxyOnly(proxyID: p.id), cfgEdit: edit, state: state([], [], proxyOK: [p.id: true]), udp: true).isBlocked)
    }

    @Test("VPN+Proxy requires the proxy to be reachable through that VPN")
    func vpnPlusProxy() {
        let p = ProxyConfig(name: "p", host: "203.0.113.1", port: 1080)
        let edit: (inout AppConfiguration) -> Void = { $0.proxies = [p] }
        let policy = RoutingPolicy.vpnPlusProxy(vpnProviderID: "a", proxyID: p.id)
        let good = decide(policy, cfgEdit: edit, state: state([vpn("a", u4)], [u4], proxyOK: [p.id: true], viaVPN: ["a": [p.id]]))
        #expect(!good.isBlocked)
        let viaPhysicalOnly = decide(policy, cfgEdit: edit, state: state([vpn("a", u4)], [u4], proxyOK: [p.id: true]))
        #expect(viaPhysicalOnly.isBlocked)
    }

    @Test("Custom route has no transport and therefore blocks")
    func custom() {
        #expect(decide(.customRoute(identifier: "x", metadata: [:]), state: state([vpn("a", u4)], [u4])).isBlocked)
    }

    @Test("Wildcard rule does not match look-alike domains")
    func lookalike() {
        let r = DomainRule(pattern: "*.claude.ai", matchType: .wildcard, policy: .anyTrustedVPN)
        #expect(!DomainMatcher.matches(rule: r, host: "evilclaude.ai", ip: "1.1.1.1", port: 443, transportProtocol: .tcp))
        #expect(!DomainMatcher.matches(rule: r, host: "claude.ai.evil.com", ip: "1.1.1.1", port: 443, transportProtocol: .tcp))
    }

    @Test("Evaluation latency benchmark with 20k domain rules")
    func benchmark() {
        var rules: [DomainRule] = []
        for i in 0..<20_000 { rules.append(DomainRule(pattern: "host\(i).example.org", matchType: .exactDomain, policy: .block)) }
        let group = DomainRuleGroup(name: "bulk", rules: rules)
        var cfg = AppConfiguration()
        cfg.domainRuleGroups = [group]
        cfg.preferences.defaultPolicy = .direct
        let st = state([], [])
        let req = ConnectionRequest(process: proc("x.app"), destinationHost: "nomatch.test", destinationIP: "1.2.3.4", destinationPort: 443)
        let ev = PolicyEvaluator()
        let t0 = CFAbsoluteTimeGetCurrent()
        for _ in 0..<20 { _ = ev.evaluate(request: req, configuration: cfg, networkState: st) }
        let perCallMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000 / 20
        print("BENCH policy evaluation, 20k rules: \(perCallMs) ms/call")
        #expect(perCallMs < 250)
    }
}
