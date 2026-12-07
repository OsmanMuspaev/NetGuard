import Foundation
import NetGuardCore
import SecureStorage

/// Native SOCKS5 (RFC 1928/1929 with remote DNS) and HTTP CONNECT proxy engine.
/// Supports strict interface binding so VPN -> Proxy -> Internet chains never leak over a physical interface.
public actor ProxyEngine {
    private let secretStore: any SecretStoring

    public init(secretStore: any SecretStoring = KeychainSecretStore()) {
        self.secretStore = secretStore
    }

    public func savePassword(_ password: String, for proxy: ProxyConfig) throws -> String {
        let key = proxy.keychainPasswordKey ?? "proxy.\(proxy.id.uuidString)"
        try secretStore.saveSecret(password, forKey: key)
        return key
    }

    public func deletePassword(for proxy: ProxyConfig) throws {
        guard let key = proxy.keychainPasswordKey else { return }
        try secretStore.deleteSecret(forKey: key)
    }

    /// Opens a tunneled TCP connection through the configured proxy to (targetHost, targetPort).
    /// When `requiredInterfaceIndex` is non-nil (e.g., for VPN + Proxy), the proxy connection is strictly bound to that interface.
    public func openTunnel(
        through proxy: ProxyConfig,
        targetHost: String,
        targetPort: UInt16,
        requiredInterfaceIndex: UInt32?
    ) throws -> BoundTCPSocket {
        let socket: BoundTCPSocket
        do {
            socket = try BoundTCPSocket.connect(
                host: proxy.host,
                port: proxy.port,
                requiredInterfaceIndex: requiredInterfaceIndex
            )
        } catch {
            throw NetGuardError.proxyUnavailable(
                proxyID: proxy.id,
                reason: error.localizedDescription
            )
        }

        let password: String?
        if proxy.requiresAuthentication, let key = proxy.keychainPasswordKey {
            password = try secretStore.loadSecret(forKey: key)
        } else {
            password = nil
        }

        do {
            switch proxy.type {
            case .socks5:
                try performSOCKS5Handshake(
                    socket: socket,
                    proxy: proxy,
                    password: password,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
            case .httpConnect, .httpsProxy:
                try performHTTPConnectHandshake(
                    socket: socket,
                    proxy: proxy,
                    password: password,
                    targetHost: targetHost,
                    targetPort: targetPort
                )
            }
            return socket
        } catch {
            socket.closeSocket()
            throw error
        }
    }

    /// Policy-aware proxy health check. Never creates a direct connection when `requiredInterfaceIndex` is specified.
    public func checkHealth(
        proxy: ProxyConfig,
        requiredInterfaceIndex: UInt32?
    ) -> ProxyHealthResult {
        let start = CFAbsoluteTimeGetCurrent()
        do {
            let socket = try BoundTCPSocket.connect(
                host: proxy.host,
                port: proxy.port,
                requiredInterfaceIndex: requiredInterfaceIndex,
                timeoutSeconds: 5.0
            )
            defer { socket.closeSocket() }

            if proxy.type == .socks5 {
                // Verify SOCKS5 greeting response (version 0x05)
                let methods: [UInt8] = proxy.requiresAuthentication ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00]
                try socket.writeAll(Data(methods))
                let reply = try socket.readExact(2)
                guard reply[0] == 0x05, reply[1] != 0xFF else {
                    return ProxyHealthResult(
                        isReachable: false,
                        errorMessage: "SOCKS5 server rejected authentication methods"
                    )
                }
            }

            let elapsedMs = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
            return ProxyHealthResult(
                isReachable: true,
                latencyMs: (elapsedMs * 10).rounded() / 10
            )
        } catch {
            return ProxyHealthResult(
                isReachable: false,
                errorMessage: error.localizedDescription
            )
        }
    }

    // MARK: - SOCKS5 (RFC 1928 & RFC 1929)

    private func performSOCKS5Handshake(
        socket: BoundTCPSocket,
        proxy: ProxyConfig,
        password: String?,
        targetHost: String,
        targetPort: UInt16
    ) throws {
        // 1. Greeting
        let greeting: [UInt8] = proxy.requiresAuthentication
            ? [0x05, 0x02, 0x00, 0x02]
            : [0x05, 0x01, 0x00]
        try socket.writeAll(Data(greeting))
        let methodSelection = try socket.readExact(2)
        guard methodSelection[0] == 0x05 else {
            throw NetGuardError.proxyProtocolError("Invalid SOCKS5 version byte \(methodSelection[0])")
        }

        switch methodSelection[1] {
        case 0x00:
            break
        case 0x02:
            guard let user = proxy.username, let pass = password else {
                throw NetGuardError.proxyAuthenticationFailed(proxyID: proxy.id)
            }
            let userBytes = Array(user.utf8)
            let passBytes = Array(pass.utf8)
            guard userBytes.count <= 255, passBytes.count <= 255 else {
                throw NetGuardError.invalidInput("SOCKS5 credentials exceed 255 bytes")
            }
            var authPacket = Data([0x01, UInt8(userBytes.count)])
            authPacket.append(contentsOf: userBytes)
            authPacket.append(UInt8(passBytes.count))
            authPacket.append(contentsOf: passBytes)
            try socket.writeAll(authPacket)

            let authReply = try socket.readExact(2)
            guard authReply[1] == 0x00 else {
                throw NetGuardError.proxyAuthenticationFailed(proxyID: proxy.id)
            }
        default:
            throw NetGuardError.proxyAuthenticationFailed(proxyID: proxy.id)
        }

        // 2. CONNECT Request using ATYP=0x03 (Domain Name) for Remote DNS resolution (prevents local DNS leaks!)
        let hostBytes = Array(targetHost.utf8)
        guard hostBytes.count <= 255 else {
            throw NetGuardError.invalidInput("Target host exceeds 255 bytes")
        }
        var req = Data([0x05, 0x01, 0x00, 0x03, UInt8(hostBytes.count)])
        req.append(contentsOf: hostBytes)
        req.append(UInt8((targetPort >> 8) & 0xFF))
        req.append(UInt8(targetPort & 0xFF))
        try socket.writeAll(req)

        // 3. CONNECT Reply
        let header = try socket.readExact(4)
        guard header[0] == 0x05, header[1] == 0x00 else {
            throw NetGuardError.proxyProtocolError("SOCKS5 CONNECT rejected with code \(header[1])")
        }
        switch header[3] {
        case 0x01: _ = try socket.readExact(4 + 2) // IPv4 + port
        case 0x04: _ = try socket.readExact(16 + 2) // IPv6 + port
        case 0x03:
            let lenByte = try socket.readExact(1)[0]
            _ = try socket.readExact(Int(lenByte) + 2)
        default:
            throw NetGuardError.proxyProtocolError("Unknown SOCKS5 address type \(header[3])")
        }
    }

    // MARK: - HTTP CONNECT

    private func performHTTPConnectHandshake(
        socket: BoundTCPSocket,
        proxy: ProxyConfig,
        password: String?,
        targetHost: String,
        targetPort: UInt16
    ) throws {
        var headers = "CONNECT \(targetHost):\(targetPort) HTTP/1.1\r\n"
        headers += "Host: \(targetHost):\(targetPort)\r\n"
        if proxy.requiresAuthentication, let user = proxy.username, let pass = password {
            let token = Data("\(user):\(pass)".utf8).base64EncodedString()
            headers += "Proxy-Authorization: Basic \(token)\r\n"
        }
        headers += "\r\n"

        guard let requestData = headers.data(using: .utf8) else {
            throw NetGuardError.invalidInput("Unable to encode HTTP CONNECT request")
        }
        try socket.writeAll(requestData)

        // Read HTTP response headers strictly up to CRLFCRLF so tunneled payload bytes are never consumed.
        var responseBytes = Data()
        let terminator = Data([0x0D, 0x0A, 0x0D, 0x0A])
        while responseBytes.count < 16_384 {
            let byte = try socket.readExact(1)
            responseBytes.append(byte)
            if responseBytes.count >= 4 && responseBytes.suffix(4) == terminator {
                break
            }
        }
        guard let responseStr = String(data: responseBytes, encoding: .utf8),
              let firstLine = responseStr.components(separatedBy: "\r\n").first else {
            throw NetGuardError.proxyProtocolError("Empty HTTP CONNECT response")
        }
        if firstLine.contains("407") {
            throw NetGuardError.proxyAuthenticationFailed(proxyID: proxy.id)
        }
        guard firstLine.contains(" 200") else {
            throw NetGuardError.proxyProtocolError("HTTP CONNECT failed: \(firstLine)")
        }
    }
}
