import Foundation
import Darwin
import NetGuardCore

/// Low-level BSD TCP socket strictly bound to a specific network interface via IP_BOUND_IF / IPV6_BOUND_IF.
/// Guarantees that outbound traffic (including VPN -> Proxy chains) cannot leak via a physical interface.
public final class BoundTCPSocket: @unchecked Sendable {
    public private(set) var fileDescriptor: Int32
    public let boundInterfaceIndex: UInt32?
    private let lock = NSLock()
    private var isClosed = false

    private init(fd: Int32, boundInterfaceIndex: UInt32?) {
        self.fileDescriptor = fd
        self.boundInterfaceIndex = boundInterfaceIndex
    }

    deinit {
        closeSocket()
    }

    public static func connect(
        host: String,
        port: UInt16,
        requiredInterfaceIndex: UInt32?,
        timeoutSeconds: Double = 8.0
    ) throws -> BoundTCPSocket {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        hints.ai_family = AF_UNSPEC

        var res: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &res)
        guard status == 0, let firstAddr = res else {
            throw NetGuardError.routeUnavailable(reason: "Unable to resolve \(host):\(port) (gai=\(status))")
        }
        defer { freeaddrinfo(res) }

        var lastErrno: Int32 = EHOSTUNREACH
        var cursor: UnsafeMutablePointer<addrinfo>? = firstAddr

        while let info = cursor {
            let family = info.pointee.ai_family
            let fd = socket(family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if fd < 0 {
                lastErrno = errno
                cursor = info.pointee.ai_next
                continue
            }

            // Apply strict interface binding BEFORE connect() so not a single SYN leaks on another interface.
            if let ifIdx = requiredInterfaceIndex {
                var idx = ifIdx
                let bindRes: Int32
                if family == AF_INET {
                    bindRes = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                } else if family == AF_INET6 {
                    bindRes = setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                } else {
                    bindRes = -1
                }
                if bindRes != 0 {
                    lastErrno = errno
                    Darwin.close(fd)
                    cursor = info.pointee.ai_next
                    continue
                }
            }

            // Set non-blocking for bounded connect timeout
            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

            let connectRes = Darwin.connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen)
            if connectRes == 0 || errno == EINPROGRESS {
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let pollRes = poll(&pfd, 1, Int32(timeoutSeconds * 1000))
                if pollRes > 0 {
                    var soError: Int32 = 0
                    var len = socklen_t(MemoryLayout<Int32>.size)
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len)
                    if soError == 0 {
                        // Restore blocking mode with read/write timeouts
                        _ = fcntl(fd, F_SETFL, flags)
                        var tv = timeval(tv_sec: Int(timeoutSeconds), tv_usec: 0)
                        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                        return BoundTCPSocket(fd: fd, boundInterfaceIndex: requiredInterfaceIndex)
                    }
                    lastErrno = soError
                } else {
                    lastErrno = pollRes == 0 ? ETIMEDOUT : errno
                }
            } else {
                lastErrno = errno
            }

            Darwin.close(fd)
            cursor = info.pointee.ai_next
        }

        throw NetGuardError.routeUnavailable(
            reason: "Failed to connect to \(host):\(port) (boundIF=\(requiredInterfaceIndex.map(String.init) ?? "none"), errno=\(lastErrno))"
        )
    }

    public func writeAll(_ data: Data) throws {
        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var totalSent = 0
            while totalSent < data.count {
                let sent = Darwin.send(fileDescriptor, base.advanced(by: totalSent), data.count - totalSent, 0)
                if sent <= 0 {
                    throw NetGuardError.ioFailure("Socket write failed (errno=\(errno))")
                }
                totalSent += sent
            }
        }
    }

    public func readExact(_ count: Int) throws -> Data {
        var buffer = Data(count: count)
        var totalRead = 0
        try buffer.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            while totalRead < count {
                let n = Darwin.recv(fileDescriptor, base.advanced(by: totalRead), count - totalRead, 0)
                if n <= 0 {
                    throw NetGuardError.ioFailure("Socket read failed or closed early (errno=\(errno))")
                }
                totalRead += n
            }
        }
        return buffer
    }

    public func readAvailable(maxBytes: Int = 4096) throws -> Data {
        var buffer = [UInt8](repeating: 0, count: maxBytes)
        let n = Darwin.recv(fileDescriptor, &buffer, maxBytes, 0)
        if n < 0 {
            throw NetGuardError.ioFailure("Socket recv failed (errno=\(errno))")
        }
        return Data(buffer.prefix(n))
    }

    public func closeSocket() {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else { return }
        isClosed = true
        Darwin.shutdown(fileDescriptor, SHUT_RDWR)
        Darwin.close(fileDescriptor)
    }
}
