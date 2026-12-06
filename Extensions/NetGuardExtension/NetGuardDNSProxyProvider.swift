import Foundation
import Network
@preconcurrency import NetworkExtension
import OSLog
import NetGuardCore
import DNSProtection
import PolicyEngine
import RouteEngine

/// Policy-enforced DNS Proxy Provider preventing direct DNS leaks for protected flows.
final class NetGuardDNSProxyProvider: NEDNSProxyProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: "com.netguard.macos.extension", category: "DNSProxy")
    private let routeEngine = RouteEngine()

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping @Sendable ((any Error)?) -> Void) {
        logger.notice("Starting NetGuard DNS Proxy Provider")
        Task {
            await routeEngine.bootstrap()
            completionHandler(nil)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        logger.notice("Stopping NetGuard DNS Proxy Provider (reason=\(reason.rawValue))")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let auditToken = flow.metaData.sourceAppAuditToken
        var host = "0.0.0.0"
        var port: UInt16 = 53
        if let tcpFlow = flow as? NEAppProxyTCPFlow, case let .hostPort(h, p) = tcpFlow.remoteFlowEndpoint {
            host = "\(h)"
            port = p.rawValue
        }

        let sem = DispatchSemaphore(value: 0)
        final class DNSBox: @unchecked Sendable {
            var blocked = true
        }
        let box = DNSBox()

        Task {
            let cfg = await routeEngine.currentConfiguration()
            let proc: ProcessIdentityDescriptor
            if let auditToken, let resolved = await routeEngine.processResolver.resolve(auditTokenData: auditToken) {
                proc = resolved
            } else {
                proc = ProcessIdentityDescriptor(pid: 0, executablePath: "mDNSResponder")
            }

            let req = ConnectionRequest(
                process: proc,
                destinationHost: host,
                destinationIP: host,
                destinationPort: port,
                transportProtocol: .udp,
                isIPv6: host.contains(":"),
                isDNSQuery: true
            )
            let decision = await routeEngine.evaluateFlow(req)
            let verdict = await routeEngine.dnsEngine.evaluateDNSFlow(
                destinationHost: host,
                destinationIP: host,
                destinationPort: port,
                isIPv6: host.contains(":"),
                selectedRoute: decision.selectedRoute,
                dnsConfig: cfg.dnsConfiguration
            )
            if case .block = verdict {
                box.blocked = true
            } else {
                box.blocked = false
            }
            sem.signal()
        }
        sem.wait()

        if box.blocked {
            let err = POSIXError(.EACCES)
            flow.open(withLocalFlowEndpoint: nil) { _ in
                flow.closeReadWithError(err)
                flow.closeWriteWithError(err)
            }
            return true
        }
        return false
    }
}
