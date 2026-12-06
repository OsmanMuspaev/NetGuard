import Foundation
import Testing
@testable import NetGuardCore
@testable import PolicyEngine
@testable import InterfaceManager
@testable import VPNDiscovery
@testable import SecureStorage
@testable import DNSProtection

@Suite("NetGuard Core & Policy Unit Tests")
struct NetGuardUnitTests {
    @Test("DomainMatcher matches exact, subdomain, wildcard, IP, and IPv4/IPv6 CIDR")
    func domainMatcherRules() {
        let exact = DomainRule(pattern: "claude.ai", matchType: .exactDomain, policy: .anyTrustedVPN)
        #expect(DomainMatcher.matches(rule: exact, host: "claude.ai", ip: "1.2.3.4", port: 443, transportProtocol: .tcp))
        #expect(!DomainMatcher.matches(rule: exact, host: "api.claude.ai", ip: "1.2.3.4", port: 443, transportProtocol: .tcp))

        let wild = DomainRule(pattern: "*.claude.ai", matchType: .wildcard, policy: .anyTrustedVPN)
        #expect(DomainMatcher.matches(rule: wild, host: "api.claude.ai", ip: "1.2.3.4", port: 443, transportProtocol: .tcp))
        #expect(!DomainMatcher.matches(rule: wild, host: "evilclaude.ai", ip: "1.2.3.4", port: 443, transportProtocol: .tcp))
        #expect(!DomainMatcher.matches(rule: wild, host: "claude.ai", ip: "1.2.3.4", port: 443, transportProtocol: .tcp))

        let sub = DomainRule(pattern: "anthropic.com", matchType: .subdomain, policy: .anyTrustedVPN)
        #expect(DomainMatcher.matches(rule: sub, host: "anthropic.com", ip: "1.2.3.4", port: 443, transportProtocol: .tcp))
        #expect(DomainMatcher.matches(rule: sub, host: "api.anthropic.com", ip: "1.2.3.4", port: 443, transportProtocol: .tcp))

        let cidr4 = DomainRule(pattern: "10.8.0.0/16", matchType: .cidr, policy: .block)
        #expect(DomainMatcher.matches(rule: cidr4, host: nil, ip: "10.8.1.250", port: 443, transportProtocol: .tcp))
        #expect(!DomainMatcher.matches(rule: cidr4, host: nil, ip: "10.9.1.1", port: 443, transportProtocol: .tcp))

        let cidr6 = DomainRule(pattern: "fd58:baa6:dead::/48", matchType: .cidr, policy: .block)
        #expect(DomainMatcher.matches(rule: cidr6, host: nil, ip: "fd58:baa6:dead::1", port: 443, transportProtocol: .tcp))
        #expect(!DomainMatcher.matches(rule: cidr6, host: nil, ip: "2001:4860:4860::8888", port: 443, transportProtocol: .tcp))
    }

    @Test("ConfigurationStore saves atomically, detects SHA-256 tampering, and restores backup")
    func configurationIntegrityAndBackup() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("NetGuardTest-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = ConfigurationStore(baseDirectory: tempDir)
        var cfg = BuiltInRulePacks.defaultConfiguration()
        cfg.trustedVPNProviderIDs.insert("amnezia")
        try await store.save(cfg)

        // Save a second time so a valid backup exists
        cfg.policyVersion = 2
        try await store.save(cfg)

        let loaded = try await store.load()
        #expect(loaded.policyVersion == 2)
        #expect(loaded.trustedVPNProviderIDs.contains("amnezia"))

        // Tamper with config.json
        let configURL = await store.configURL
        try Data("{\"corrupted\":true}".utf8).write(to: configURL, options: .atomic)
        do {
            _ = try await store.load()
            Issue.record("Expected configurationCorrupted error")
        } catch let err as NetGuardError {
            if case .configurationCorrupted = err {
                // Expected fail-closed behavior
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }

        let restored = try await store.restoreFromBackup()
        #expect(restored.trustedVPNProviderIDs.contains("amnezia"))
    }

    @Test("InMemorySecretStore saves, loads, and deletes proxy passwords without plaintext in config")
    func secretStoreLifecycle() throws {
        let secrets = InMemorySecretStore()
        try secrets.saveSecret("s3cr3t-pass", forKey: "proxy-us-1")
        #expect(try secrets.loadSecret(forKey: "proxy-us-1") == "s3cr3t-pass")
        try secrets.deleteSecret(forKey: "proxy-us-1")
        #expect(try secrets.loadSecret(forKey: "proxy-us-1") == nil)
    }

    @Test("DNSProtectionEngine blocks direct port 53, DoT, and unauthorized DoH for protected routes")
    func dnsProtectionChecks() async {
        let engine = DNSProtectionEngine()
        let config = DNSConfiguration(
            mode: .followRouteVPN,
            blockDirectPort53: true,
            blockUnauthorizedDoH: true,
            blockUnauthorizedDoT: true,
            enforceIPv6Protection: true
        )
        let directRoute = ResolvedRoute.direct(interfaceName: "en0")
        let vpnRoute = ResolvedRoute.vpn(providerID: "amnezia", interfaceName: "utun4", interfaceIndex: 32, epochToken: "ep1")

        let direct53 = await engine.evaluateDNSFlow(destinationHost: "8.8.8.8", destinationIP: "8.8.8.8", destinationPort: 53, isIPv6: false, selectedRoute: directRoute, dnsConfig: config)
        if case .block = direct53 {} else { Issue.record("Expected direct port 53 to block") }

        let directDoH = await engine.evaluateDNSFlow(destinationHost: "dns.google", destinationIP: "8.8.8.8", destinationPort: 443, isIPv6: false, selectedRoute: directRoute, dnsConfig: config)
        if case .block = directDoH {} else { Issue.record("Expected direct DoH to block") }

        let directDoT = await engine.evaluateDNSFlow(destinationHost: "one.one.one.one", destinationIP: "1.1.1.1", destinationPort: 853, isIPv6: false, selectedRoute: directRoute, dnsConfig: config)
        if case .block = directDoT {} else { Issue.record("Expected direct DoT to block") }

        let vpnDNS = await engine.evaluateDNSFlow(destinationHost: "10.8.1.1", destinationIP: "10.8.1.1", destinationPort: 53, isIPv6: false, selectedRoute: vpnRoute, dnsConfig: config)
        if case .allowViaRoute = vpnDNS {} else { Issue.record("Expected VPN DNS to be allowed") }
    }
}
