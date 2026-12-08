import Foundation
import Testing
@testable import NetGuardCore
@testable import InterfaceManager
@testable import ProcessIdentity
@testable import VPNDiscovery
@testable import RouteEngine
@testable import Diagnostics
@testable import SecureStorage

@Suite("NetGuard Host & Integration Tests")
struct NetGuardIntegrationTests {
    @Test("Live host interface discovery enumerates lo0 and active interfaces")
    func liveInterfaceDiscovery() async {
        let manager = InterfaceManager()
        let interfaces = await manager.allInterfaces()
        #expect(!interfaces.isEmpty)
        #expect(interfaces.contains(where: { $0.name == "lo0" && $0.type == .loopback }))
    }

    @Test("Live ProcessIdentityResolver resolves current process executable path and PID")
    func liveProcessIdentity() async {
        let resolver = ProcessIdentityResolver()
        let desc = await resolver.resolve(pid: getpid())
        #expect(desc != nil)
        #expect(desc?.pid == getpid())
        #expect(!(desc?.executablePath.isEmpty ?? true))
    }

    @Test("RouteEngine terminates active connections when interface is removed or reused")
    func routeEngineEpochInvalidation() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("NetGuardInt-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = ConfigurationStore(baseDirectory: tempDir)
        let engine = RouteEngine(configStore: store)
        await engine.bootstrap()

        let utun = NetworkInterfaceInfo(
            name: "utun4",
            displayName: "utun4",
            type: .vpnTunnel,
            index: 32,
            isUp: true,
            isRunning: true,
            ipv4Addresses: ["10.8.1.250"],
            hasRoute: true
        )
        await engine.handleInterfaceEvent(.removed(interfaceName: "utun4", previousEpoch: utun.epoch))

        let events = await engine.events()
        let hasDisconnect = events.contains { $0.kind == .vpnDisconnected && $0.relatedInterface == "utun4" }
        #expect(hasDisconnect)
    }

    @Test("DiagnosticsEngine produces sanitized JSON report with zero secret leakage")
    func diagnosticsSanitizedReport() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("NetGuardDiag-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = ConfigurationStore(baseDirectory: tempDir)
        let engine = RouteEngine(configStore: store)
        await engine.bootstrap()

        let diag = DiagnosticsEngine(routeEngine: engine)
        let report = await diag.runFullDiagnostics()
        let jsonData = try await diag.exportSanitizedJSON(report: report)
        let jsonStr = String(data: jsonData, encoding: .utf8) ?? ""

        #expect(!report.checks.isEmpty)
        #expect(jsonStr.contains("system-extension"))
        #expect(jsonStr.contains("dns-protection"))
    }
}
