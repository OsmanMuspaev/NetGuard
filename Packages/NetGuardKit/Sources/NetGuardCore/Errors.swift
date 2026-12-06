import Foundation

public enum NetGuardError: Error, Sendable, Equatable, LocalizedError {
    case routeUnavailable(reason: String)
    case routeUnverified(interfaceName: String, reason: String)
    case staleInterfaceEpoch(interfaceName: String, expectedEpoch: String, actualEpoch: String?)
    case policyBlocked(reason: String)
    case policyConflict(details: String)
    case proxyUnavailable(proxyID: UUID, reason: String)
    case proxyProtocolError(String)
    case proxyAuthenticationFailed(proxyID: UUID)
    case dnsViolation(reason: String)
    case processIdentityUnverified(pid: Int32)
    case configurationCorrupted(reason: String)
    case configurationMigrationFailed(from: Int, to: Int, reason: String)
    case keychainError(status: Int32, operation: String)
    case systemExtensionUnavailable(reason: String)
    case browserIsolationFailed(reason: String)
    case invalidInput(String)
    case ioFailure(String)

    public var errorDescription: String? {
        switch self {
        case .routeUnavailable(let reason):
            return "Route unavailable: \(reason)"
        case .routeUnverified(let name, let reason):
            return "Route on \(name) is unverified: \(reason)"
        case .staleInterfaceEpoch(let name, let expected, let actual):
            return "Stale interface epoch on \(name) (expected \(expected), actual \(actual ?? "none"))"
        case .policyBlocked(let reason):
            return "Blocked by policy: \(reason)"
        case .policyConflict(let details):
            return "Policy conflict: \(details)"
        case .proxyUnavailable(let id, let reason):
            return "Proxy \(id.uuidString) unavailable: \(reason)"
        case .proxyProtocolError(let msg):
            return "Proxy protocol error: \(msg)"
        case .proxyAuthenticationFailed(let id):
            return "Proxy authentication failed for \(id.uuidString)"
        case .dnsViolation(let reason):
            return "DNS policy violation: \(reason)"
        case .processIdentityUnverified(let pid):
            return "Unable to verify process identity for PID \(pid)"
        case .configurationCorrupted(let reason):
            return "Configuration corrupted (fail-closed active): \(reason)"
        case .configurationMigrationFailed(let from, let to, let reason):
            return "Configuration migration v\(from)->v\(to) failed: \(reason)"
        case .keychainError(let status, let operation):
            return "Keychain \(operation) failed with OSStatus \(status)"
        case .systemExtensionUnavailable(let reason):
            return "System extension unavailable: \(reason)"
        case .browserIsolationFailed(let reason):
            return "Browser isolation error: \(reason)"
        case .invalidInput(let msg):
            return "Invalid input: \(msg)"
        case .ioFailure(let msg):
            return "I/O failure: \(msg)"
        }
    }
}
