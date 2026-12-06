import Darwin
import Foundation
import NetGuardCore

/// Deterministic matcher for exact domains, subdomains, wildcards, IPs, and IPv4/IPv6 CIDRs.
public enum DomainMatcher {
    public static func matches(
        rule: DomainRule,
        host: String?,
        ip: String,
        port: UInt16,
        transportProtocol: ProtocolFilter
    ) -> Bool {
        guard rule.isEnabled else { return false }

        if let rulePort = rule.port, rulePort != port {
            return false
        }
        if rule.protocolFilter != .any && transportProtocol != .any && rule.protocolFilter != transportProtocol {
            return false
        }

        let pattern = rule.pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !pattern.isEmpty else { return false }

        switch rule.matchType {
        case .exactDomain:
            guard let normalizedHost = normalizeHost(host) else { return false }
            return normalizedHost == pattern

        case .subdomain:
            guard let normalizedHost = normalizeHost(host) else { return false }
            return normalizedHost == pattern || normalizedHost.hasSuffix("." + pattern)

        case .wildcard:
            guard let normalizedHost = normalizeHost(host) else { return false }
            return matchWildcard(pattern: pattern, host: normalizedHost)

        case .ipAddress:
            return ip.lowercased() == pattern

        case .cidr:
            return matchCIDR(cidr: pattern, ip: ip)
        }
    }

    public static func matchesDomainString(pattern rawPattern: String, host: String?) -> Bool {
        guard let normalizedHost = normalizeHost(host) else { return false }
        let pattern = rawPattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !pattern.isEmpty else { return false }
        if pattern.contains("*") {
            return matchWildcard(pattern: pattern, host: normalizedHost)
        }
        return normalizedHost == pattern || normalizedHost.hasSuffix("." + pattern)
    }

    private static func normalizeHost(_ host: String?) -> String? {
        guard let h = host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !h.isEmpty else {
            return nil
        }
        return h.hasSuffix(".") ? String(h.dropLast()) : h
    }

    private static func matchWildcard(pattern: String, host: String) -> Bool {
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(2))
            guard !suffix.isEmpty else { return false }
            // "*.claude.ai" matches "api.claude.ai" and "a.b.claude.ai", NOT "evilclaude.ai" or bare "claude.ai"
            return host.hasSuffix("." + suffix) && host.count > suffix.count + 1
        }
        // General glob-style wildcard matching
        let escaped = NSRegularExpression.escapedPattern(for: pattern)
            .replacingOccurrences(of: "\\*", with: ".*")
        guard let regex = try? NSRegularExpression(pattern: "^\(escaped)$", options: .caseInsensitive) else {
            return false
        }
        let range = NSRange(host.startIndex..<host.endIndex, in: host)
        return regex.firstMatch(in: host, options: [], range: range) != nil
    }

    public static func matchCIDR(cidr: String, ip: String) -> Bool {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2,
              let prefixLen = Int(parts[1]) else {
            return false
        }
        let networkStr = String(parts[0])

        // Try IPv4
        var net4 = in_addr()
        var addr4 = in_addr()
        if inet_pton(AF_INET, networkStr, &net4) == 1,
           inet_pton(AF_INET, ip, &addr4) == 1 {
            guard prefixLen >= 0 && prefixLen <= 32 else { return false }
            if prefixLen == 0 { return true }
            let mask: UInt32 = prefixLen == 32 ? UInt32.max : (~UInt32(0) << UInt32(32 - prefixLen))
            let netHostOrder = UInt32(bigEndian: net4.s_addr)
            let addrHostOrder = UInt32(bigEndian: addr4.s_addr)
            return (netHostOrder & mask) == (addrHostOrder & mask)
        }

        // Try IPv6
        var net6 = in6_addr()
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, networkStr, &net6) == 1,
           inet_pton(AF_INET6, ip, &addr6) == 1 {
            guard prefixLen >= 0 && prefixLen <= 128 else { return false }
            let netBytes = withUnsafeBytes(of: &net6) { Array($0) }
            let addrBytes = withUnsafeBytes(of: &addr6) { Array($0) }
            let fullBytes = prefixLen / 8
            let remainingBits = prefixLen % 8

            for i in 0..<fullBytes {
                if netBytes[i] != addrBytes[i] { return false }
            }
            if remainingBits > 0 {
                let mask = UInt8(0xFF) << UInt8(8 - remainingBits)
                if (netBytes[fullBytes] & mask) != (addrBytes[fullBytes] & mask) {
                    return false
                }
            }
            return true
        }

        return false
    }

    public static func isPrivateOrLocalIP(_ ip: String) -> Bool {
        let localRanges = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fe80::/10",
            "fc00::/7"
        ]
        return localRanges.contains { matchCIDR(cidr: $0, ip: ip) }
    }
}
