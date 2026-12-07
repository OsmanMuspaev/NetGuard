import Darwin
import Foundation
import Testing
@testable import NetGuardCore
@testable import ProxyEngine
@testable import SecureStorage

/// Minimal single-purpose TCP server on 127.0.0.1 used to exercise the real proxy client code over real sockets.
final class LoopbackServer: @unchecked Sendable {
    let port: UInt16
    private let listenFD: Int32
    private let lock = NSLock()
    private var _captured: [UInt8] = []

    var captured: [UInt8] { lock.withLock { _captured } }

    init(handler: @escaping @Sendable (Int32, LoopbackServer) -> Void) throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NetGuardError.ioFailure("socket") }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)
        let b = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard b == 0, Darwin.listen(fd, 4) == 0 else { throw NetGuardError.ioFailure("bind/listen") }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        self.port = UInt16(bigEndian: bound.sin_port)
        self.listenFD = fd
        DispatchQueue.global().async { [self] in
            let client = Darwin.accept(fd, nil, nil)
            if client >= 0 {
                var tv = timeval(tv_sec: 3, tv_usec: 0)
                setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                handler(client, self)
                Darwin.close(client)
            }
        }
    }

    deinit { Darwin.close(listenFD) }

    func record(_ bytes: [UInt8]) { lock.withLock { _captured += bytes } }

    func recv(_ fd: Int32, max: Int = 512) -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: max)
        let n = Darwin.recv(fd, &buf, max, 0)
        let out = n > 0 ? Array(buf.prefix(n)) : []
        record(out)
        return out
    }

    func send(_ fd: Int32, _ bytes: [UInt8]) {
        var copy = bytes
        _ = Darwin.send(fd, &copy, copy.count, 0)
    }
}

@Suite("Proxy engine over loopback sockets")
struct ProxyLoopbackTests {
    private func lo0() -> UInt32 { if_nametoindex("lo0") }

    @Test("SOCKS5 with username/password auth sends domain unresolved (remote DNS) and relays data")
    func socks5AuthRemoteDNS() async throws {
        let secrets = InMemorySecretStore()
        let server = try LoopbackServer { fd, srv in
            _ = srv.recv(fd)
            srv.send(fd, [0x05, 0x02])
            let auth = srv.recv(fd)
            let ok = auth.first == 0x01 && auth.count >= 3
            srv.send(fd, [0x01, ok ? 0x00 : 0x01])
            let req = srv.recv(fd)
            guard req.count > 4, req[3] == 0x03 else { return }
            srv.send(fd, [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            srv.send(fd, Array("HELLO".utf8))
        }
        let engine = ProxyEngine(secretStore: secrets)
        var proxy = ProxyConfig(name: "t", type: .socks5, host: "127.0.0.1", port: server.port,
                                username: "alice", requiresAuthentication: true)
        proxy.keychainPasswordKey = try await engine.savePassword("s3cret", for: proxy)

        let sock = try await engine.openTunnel(through: proxy, targetHost: "api.anthropic.com",
                                               targetPort: 443, requiredInterfaceIndex: lo0())
        defer { sock.closeSocket() }
        let data = try sock.readExact(5)
        #expect(String(decoding: data, as: UTF8.self) == "HELLO")

        let seen = server.captured
        let text = String(decoding: seen, as: UTF8.self)
        #expect(text.contains("api.anthropic.com"))
        #expect(text.contains("alice"))
    }

    @Test("SOCKS5 wrong password fails closed with an error")
    func socks5WrongPassword() async throws {
        let server = try LoopbackServer { fd, srv in
            _ = srv.recv(fd)
            srv.send(fd, [0x05, 0x02])
            _ = srv.recv(fd)
            srv.send(fd, [0x01, 0x01])
        }
        let engine = ProxyEngine(secretStore: InMemorySecretStore())
        var proxy = ProxyConfig(name: "t", type: .socks5, host: "127.0.0.1", port: server.port,
                                username: "alice", requiresAuthentication: true)
        proxy.keychainPasswordKey = try await engine.savePassword("bad", for: proxy)
        await #expect(throws: (any Error).self) {
            _ = try await engine.openTunnel(through: proxy, targetHost: "example.com",
                                            targetPort: 443, requiredInterfaceIndex: lo0())
        }
    }

    @Test("HTTP CONNECT with Basic auth tunnels and carries target authority")
    func httpConnect() async throws {
        let server = try LoopbackServer { fd, srv in
            let req = srv.recv(fd, max: 2048)
            let text = String(decoding: req, as: UTF8.self)
            guard text.hasPrefix("CONNECT example.com:443"), text.contains("Proxy-Authorization: Basic") else { return }
            srv.send(fd, Array("HTTP/1.1 200 Connection established\r\n\r\n".utf8))
            srv.send(fd, Array("PONG".utf8))
        }
        let engine = ProxyEngine(secretStore: InMemorySecretStore())
        var proxy = ProxyConfig(name: "h", type: .httpConnect, host: "127.0.0.1", port: server.port,
                                username: "bob", requiresAuthentication: true)
        proxy.keychainPasswordKey = try await engine.savePassword("pw", for: proxy)
        let sock = try await engine.openTunnel(through: proxy, targetHost: "example.com",
                                               targetPort: 443, requiredInterfaceIndex: lo0())
        defer { sock.closeSocket() }
        #expect(String(decoding: try sock.readExact(4), as: UTF8.self) == "PONG")
    }

    @Test("HTTP CONNECT 403 is an error, never a silent direct fallback")
    func httpConnectRejected() async throws {
        let server = try LoopbackServer { fd, srv in
            _ = srv.recv(fd, max: 2048)
            srv.send(fd, Array("HTTP/1.1 403 Forbidden\r\n\r\n".utf8))
        }
        let engine = ProxyEngine(secretStore: InMemorySecretStore())
        let proxy = ProxyConfig(name: "h", type: .httpConnect, host: "127.0.0.1", port: server.port)
        await #expect(throws: (any Error).self) {
            _ = try await engine.openTunnel(through: proxy, targetHost: "example.com",
                                            targetPort: 443, requiredInterfaceIndex: lo0())
        }
    }

    @Test("Dead proxy: connection refused is reported unreachable")
    func deadProxy() async throws {
        let server = try LoopbackServer { _, _ in }
        let port = server.port
        _ = server  // keep until here
        let engine = ProxyEngine(secretStore: InMemorySecretStore())
        let dead = ProxyConfig(name: "d", type: .socks5, host: "127.0.0.1", port: port &+ 1)
        let health = await engine.checkHealth(proxy: dead, requiredInterfaceIndex: lo0())
        #expect(health.isReachable == false)
    }

    @Test("Binding to a nonexistent interface index fails instead of falling back")
    func boundInterfaceFailure() async throws {
        let server = try LoopbackServer { _, _ in }
        let engine = ProxyEngine(secretStore: InMemorySecretStore())
        let proxy = ProxyConfig(name: "x", type: .socks5, host: "127.0.0.1", port: server.port)
        let health = await engine.checkHealth(proxy: proxy, requiredInterfaceIndex: 9999)
        #expect(health.isReachable == false)
    }
}
