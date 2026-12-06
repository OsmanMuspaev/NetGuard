import Foundation
import Network
@preconcurrency import NetworkExtension
import OSLog
import NetGuardCore
import ProcessIdentity
import ProxyEngine
import PolicyEngine
import RouteEngine

/// Fail-Closed Transparent Proxy Provider.
///
/// Critical macOS NetworkExtension security invariant (verified in NETransparentProxyProvider.h):
/// Returning `false` from `handleNewFlow(_:)` relinquishes the flow back to the OS,
/// which allows direct communication over the physical interface. Therefore:
/// - `.direct` flows return `false` (native OS routing, zero proxy overhead).
/// - `.block` flows return `true` (claimed) and are immediately closed with EACCES.
/// - `.vpn`, `.interface`, `.proxy`, and `.vpnPlusProxy` flows return `true` and are
///   relayed strictly over sockets pinned via `IP_BOUND_IF` / `IPV6_BOUND_IF`.
final class NetGuardTransparentProxyProvider: NETransparentProxyProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: "com.netguard.macos.extension", category: "TransparentProxy")
    private let routeEngine = RouteEngine()
    private let activeSocketsLock = NSLock()
    private var activeRelays: [UUID: BoundTCPSocket] = [:]

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping @Sendable ((any Error)?) -> Void) {
        logger.notice("Starting NetGuard Transparent Proxy Provider")
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

        let ipv4Rule = NENetworkRule(
            remoteNetworkEndpoint: NWEndpoint.hostPort(host: "0.0.0.0", port: .any),
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
        let ipv6Rule = NENetworkRule(
            remoteNetworkEndpoint: NWEndpoint.hostPort(host: "::", port: .any),
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
        settings.includedNetworkRules = [ipv4Rule, ipv6Rule]

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                self?.logger.error("Failed to apply transparent proxy settings: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            Task {
                await self?.routeEngine.bootstrap()
                completionHandler(nil)
            }
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        logger.notice("Stopping NetGuard Transparent Proxy Provider (reason=\(reason.rawValue))")
        terminateAllActiveRelays()
        Task {
            await routeEngine.shutdown()
            completionHandler()
        }
    }

    override func sleep(completionHandler: @escaping @Sendable () -> Void) {
        logger.info("System entering sleep; terminating active proxied relays")
        terminateAllActiveRelays()
        completionHandler()
    }

    override func wake() {
        logger.info("System woke from sleep; re-verifying interfaces and VPN epochs")
        Task {
            _ = await routeEngine.interfaceManager.allInterfaces()
            _ = await routeEngine.vpnDiscovery.discoverProviders()
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let udpFlow = flow as? NEAppProxyUDPFlow {
            return rejectFlowFailClosed(udpFlow, reason: "Direct UDP/QUIC blocked unless explicitly routed through verified tunnel")
        }
        guard let tcpFlow = flow as? NEAppProxyTCPFlow else {
            return rejectFlowFailClosed(flow, reason: "Unsupported flow type")
        }

        let (destHost, destPort) = extractHostPort(from: tcpFlow.remoteFlowEndpoint)
        let auditData = flow.metaData.sourceAppAuditToken
        let fallbackBundleID = flow.metaData.sourceAppSigningIdentifier

        let semaphore = DispatchSemaphore(value: 0)
        final class DecisionBox: @unchecked Sendable {
            var decision: PolicyDecision?
        }
        let box = DecisionBox()

        Task {
            let process: ProcessIdentityDescriptor
            if let auditData, let resolved = await routeEngine.processResolver.resolve(auditTokenData: auditData) {
                process = resolved
            } else {
                process = ProcessIdentityDescriptor(
                    pid: 0,
                    bundleID: fallbackBundleID,
                    executablePath: fallbackBundleID ?? "unknown",
                    signingIdentifier: fallbackBundleID
                )
            }

            let isIPv6 = destHost.contains(":")
            let req = ConnectionRequest(
                process: process,
                destinationHost: destHost,
                destinationIP: destHost,
                destinationPort: destPort,
                transportProtocol: .tcp,
                isIPv6: isIPv6
            )
            box.decision = await routeEngine.evaluateFlow(req)
            semaphore.signal()
        }
        semaphore.wait()

        guard let decision = box.decision else {
            return rejectFlowFailClosed(flow, reason: "Policy evaluation failed")
        }

        switch decision.selectedRoute {
        case .direct:
            return false

        case .block(let reason):
            return rejectFlowFailClosed(flow, reason: reason)

        case .vpn(_, _, let ifaceIndex, _), .interface(_, let ifaceIndex, _):
            startBoundTCPRelay(
                flow: tcpFlow,
                connectionID: UUID(),
                host: destHost,
                port: destPort,
                requiredInterfaceIndex: ifaceIndex,
                proxyID: nil
            )
            return true

        case .proxy(let proxyID, _):
            startBoundTCPRelay(
                flow: tcpFlow,
                connectionID: UUID(),
                host: destHost,
                port: destPort,
                requiredInterfaceIndex: nil,
                proxyID: proxyID
            )
            return true

        case .vpnPlusProxy(_, _, let ifaceIndex, _, let proxyID):
            startBoundTCPRelay(
                flow: tcpFlow,
                connectionID: UUID(),
                host: destHost,
                port: destPort,
                requiredInterfaceIndex: ifaceIndex,
                proxyID: proxyID
            )
            return true
        }
    }

    private func extractHostPort(from endpoint: NWEndpoint) -> (String, UInt16) {
        if case let .hostPort(host, port) = endpoint {
            return ("\(host)", port.rawValue)
        }
        return ("0.0.0.0", 0)
    }

    private func rejectFlowFailClosed(_ flow: NEAppProxyFlow, reason: String) -> Bool {
        logger.debug("Fail-closed rejecting flow: \(reason)")
        let err = POSIXError(.EACCES)
        flow.open(withLocalFlowEndpoint: nil) { _ in
            flow.closeReadWithError(err)
            flow.closeWriteWithError(err)
        }
        return true
    }

    private func startBoundTCPRelay(
        flow: NEAppProxyTCPFlow,
        connectionID: UUID,
        host: String,
        port: UInt16,
        requiredInterfaceIndex: UInt32?,
        proxyID: UUID?
    ) {
        Task.detached { [weak self] in
            guard let self else { return }
            do {
                let socket: BoundTCPSocket
                if let proxyID {
                    let cfg = await self.routeEngine.currentConfiguration()
                    guard let proxy = cfg.proxies.first(where: { $0.id == proxyID }) else {
                        throw NetGuardError.proxyUnavailable(proxyID: proxyID, reason: "Proxy not found")
                    }
                    socket = try await self.routeEngine.proxyEngine.openTunnel(
                        through: proxy,
                        targetHost: host,
                        targetPort: port,
                        requiredInterfaceIndex: requiredInterfaceIndex
                    )
                } else {
                    socket = try BoundTCPSocket.connect(
                        host: host,
                        port: port,
                        requiredInterfaceIndex: requiredInterfaceIndex
                    )
                }

                self.registerRelay(id: connectionID, socket: socket)
                flow.open(withLocalFlowEndpoint: nil) { openErr in
                    if let openErr {
                        socket.closeSocket()
                        self.unregisterRelay(id: connectionID)
                        flow.closeReadWithError(openErr)
                        flow.closeWriteWithError(openErr)
                        return
                    }
                    self.pumpFlowToSocket(flow: flow, socket: socket, connectionID: connectionID)
                    self.pumpSocketToFlow(flow: flow, socket: socket, connectionID: connectionID)
                }
            } catch {
                self.logger.warning("Fail-closed relay setup error for \(host):\(port): \(error.localizedDescription)")
                flow.open(withLocalFlowEndpoint: nil) { _ in
                    flow.closeReadWithError(error)
                    flow.closeWriteWithError(error)
                }
            }
        }
    }

    private func pumpFlowToSocket(flow: NEAppProxyTCPFlow, socket: BoundTCPSocket, connectionID: UUID) {
        flow.readData { [weak self] data, error in
            if let error {
                socket.closeSocket()
                self?.unregisterRelay(id: connectionID)
                flow.closeWriteWithError(error)
                return
            }
            guard let data, !data.isEmpty else {
                socket.closeSocket()
                self?.unregisterRelay(id: connectionID)
                return
            }
            do {
                try socket.writeAll(data)
                self?.pumpFlowToSocket(flow: flow, socket: socket, connectionID: connectionID)
            } catch {
                socket.closeSocket()
                self?.unregisterRelay(id: connectionID)
                flow.closeReadWithError(error)
            }
        }
    }

    private func pumpSocketToFlow(flow: NEAppProxyTCPFlow, socket: BoundTCPSocket, connectionID: UUID) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            while true {
                do {
                    let chunk = try socket.readAvailable(maxBytes: 16384)
                    if chunk.isEmpty {
                        flow.closeWriteWithError(nil)
                        break
                    }
                    let sem = DispatchSemaphore(value: 0)
                    var writeErr: (any Error)?
                    flow.write(chunk) { err in
                        writeErr = err
                        sem.signal()
                    }
                    sem.wait()
                    if writeErr != nil { break }
                } catch {
                    flow.closeWriteWithError(error)
                    break
                }
            }
            socket.closeSocket()
            self?.unregisterRelay(id: connectionID)
        }
    }

    private func registerRelay(id: UUID, socket: BoundTCPSocket) {
        activeSocketsLock.withLock { activeRelays[id] = socket }
    }

    private func unregisterRelay(id: UUID) {
        activeSocketsLock.withLock { _ = activeRelays.removeValue(forKey: id) }
    }

    private func terminateAllActiveRelays() {
        let sockets = activeSocketsLock.withLock { () -> [BoundTCPSocket] in
            let all = Array(activeRelays.values)
            activeRelays.removeAll()
            return all
        }
        for s in sockets { s.closeSocket() }
    }
}
