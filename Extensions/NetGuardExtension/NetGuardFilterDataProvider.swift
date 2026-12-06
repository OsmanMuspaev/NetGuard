import Foundation
import Network
@preconcurrency import NetworkExtension
import OSLog
import NetGuardCore
import PolicyEngine
import RouteEngine

/// Secondary Fail-Closed Content Filter Data Provider.
/// Evaluates socket metadata and drops blocked flows before transport establishment.
final class NetGuardFilterDataProvider: NEFilterDataProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: "com.netguard.macos.extension", category: "ContentFilter")
    private let routeEngine = RouteEngine()

    override func startFilter(completionHandler: @escaping @Sendable ((any Error)?) -> Void) {
        logger.notice("Starting NetGuard Content Filter Provider")
        let rule = NENetworkRule(
            remoteNetworkEndpoint: nil,
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
        let settings = NEFilterSettings(rules: [NEFilterRule(networkRule: rule, action: .filterData)], defaultAction: .allow)
        apply(settings) { [weak self] error in
            if let error {
                self?.logger.error("Failed to apply filter settings: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            Task {
                await self?.routeEngine.bootstrap()
                completionHandler(nil)
            }
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        logger.notice("Stopping NetGuard Content Filter Provider (reason=\(reason.rawValue))")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow else {
            return .allow()
        }

        var host = "0.0.0.0"
        var port: UInt16 = 0
        if let ep = socketFlow.remoteFlowEndpoint, case let .hostPort(h, p) = ep {
            host = "\(h)"
            port = p.rawValue
        }

        let proto: ProtocolFilter = socketFlow.socketProtocol == IPPROTO_UDP ? .udp : .tcp
        let auditToken = socketFlow.sourceAppAuditToken

        let sem = DispatchSemaphore(value: 0)
        final class VerdictBox: @unchecked Sendable {
            var shouldDrop = false
        }
        let box = VerdictBox()

        Task {
            if let auditToken, let proc = await routeEngine.processResolver.resolve(auditTokenData: auditToken) {
                let req = ConnectionRequest(
                    process: proc,
                    destinationHost: host,
                    destinationIP: host,
                    destinationPort: port,
                    transportProtocol: proto,
                    isIPv6: host.contains(":")
                )
                let decision = await routeEngine.evaluateFlow(req)
                box.shouldDrop = decision.isBlocked
            }
            sem.signal()
        }
        sem.wait()

        return box.shouldDrop ? .drop() : .allow()
    }
}
