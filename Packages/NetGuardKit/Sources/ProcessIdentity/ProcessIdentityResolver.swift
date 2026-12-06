import Foundation
import Darwin
import Security
import NetGuardCore

public struct InstalledApplicationInfo: Identifiable, Codable, Sendable, Equatable {
    public var id: String { bundleID ?? executablePath }
    public let name: String
    public let bundleID: String?
    public let appPath: String
    public let executablePath: String
    public let teamID: String?
    public let signingIdentifier: String?
    public let isRunning: Bool

    public init(
        name: String,
        bundleID: String?,
        appPath: String,
        executablePath: String,
        teamID: String? = nil,
        signingIdentifier: String? = nil,
        isRunning: Bool = false
    ) {
        self.name = name
        self.bundleID = bundleID
        self.appPath = appPath
        self.executablePath = executablePath
        self.teamID = teamID
        self.signingIdentifier = signingIdentifier
        self.isRunning = isRunning
    }
}

/// Resolves reliable process identity via audit tokens, SecCode signing info, executable path, and parent ancestry.
public actor ProcessIdentityResolver {
    private static let sharedInterpreters: Set<String> = [
        "node", "python", "python3", "ruby", "perl", "sh", "bash", "zsh", "fish", "java", "deno", "bun"
    ]

    private var cache: [Int32: (descriptor: ProcessIdentityDescriptor, observedAt: Date)] = [:]
    private var browserProfilePIDMap: [Int32: UUID] = [:]

    public init() {}

    public func registerBrowserProfileProcess(pid: Int32, profileID: UUID) {
        browserProfilePIDMap[pid] = profileID
        cache.removeValue(forKey: pid)
    }

    public func unregisterBrowserProfileProcess(pid: Int32) {
        browserProfilePIDMap.removeValue(forKey: pid)
        cache.removeValue(forKey: pid)
    }

    public func clearCache() {
        cache.removeAll()
    }

    public func resolve(pid: Int32) -> ProcessIdentityDescriptor? {
        if let cached = cache[pid], Date().timeIntervalSince(cached.observedAt) < 5.0 {
            return cached.descriptor
        }

        let execPath = executablePath(for: pid)
        guard !execPath.isEmpty else { return nil }

        let parentPID = parentProcessID(for: pid)
        let signing = codeSigningInfo(forPID: pid)
        let bundleID = bundleIdentifier(forExecutablePath: execPath) ?? signing.identifier
        let profileID = resolveBrowserProfileID(pid: pid, parentPID: parentPID)

        let descriptor = ProcessIdentityDescriptor(
            pid: pid,
            parentPID: parentPID,
            bundleID: bundleID,
            executablePath: execPath,
            signingIdentifier: signing.identifier,
            teamID: signing.teamID,
            isPlatformBinary: signing.isPlatformBinary,
            browserProfileID: profileID
        )
        cache[pid] = (descriptor, Date())
        return descriptor
    }

    public func resolve(auditTokenData: Data) -> ProcessIdentityDescriptor? {
        guard auditTokenData.count == MemoryLayout<audit_token_t>.size else { return nil }
        let token = auditTokenData.withUnsafeBytes { $0.load(as: audit_token_t.self) }
        // Darwin audit_token_t layout: val.5 is the originating PID.
        let pid = Int32(bitPattern: token.val.5)
        guard pid > 0 else { return nil }

        let execPath = executablePath(for: pid)
        let parentPID = parentProcessID(for: pid)
        let signing = codeSigningInfo(forAuditTokenData: auditTokenData) ?? codeSigningInfo(forPID: pid)
        let bundleID = bundleIdentifier(forExecutablePath: execPath) ?? signing.identifier
        let profileID = resolveBrowserProfileID(pid: pid, parentPID: parentPID)

        return ProcessIdentityDescriptor(
            pid: pid,
            parentPID: parentPID,
            bundleID: bundleID,
            executablePath: execPath.isEmpty ? (signing.identifier ?? "pid:\(pid)") : execPath,
            signingIdentifier: signing.identifier,
            teamID: signing.teamID,
            isPlatformBinary: signing.isPlatformBinary,
            browserProfileID: profileID
        )
    }

    /// Walks up the process ancestry tree (bounded to 8 hops) to detect inherited protection for child processes.
    public func ancestryChain(startingAt pid: Int32, maxDepth: Int = 8) -> [ProcessIdentityDescriptor] {
        var chain: [ProcessIdentityDescriptor] = []
        var visited = Set<Int32>()
        var currentPID = pid

        for _ in 0..<maxDepth {
            guard currentPID > 1, !visited.contains(currentPID) else { break }
            visited.insert(currentPID)
            guard let desc = resolve(pid: currentPID) else { break }
            chain.append(desc)
            if desc.parentPID <= 1 || desc.parentPID == currentPID { break }
            currentPID = desc.parentPID
        }
        return chain
    }

    public func isSharedInterpreter(_ descriptor: ProcessIdentityDescriptor) -> Bool {
        let base = URL(fileURLWithPath: descriptor.executablePath).lastPathComponent.lowercased()
        return Self.sharedInterpreters.contains(base)
    }

    /// Discovers installed .app bundles in /Applications and ~/Applications.
    public func discoverInstalledApplications(runningBundleIDs: Set<String> = []) -> [InstalledApplicationInfo] {
        let fm = FileManager.default
        let searchDirs = [
            "/Applications",
            (NSHomeDirectory() as NSString).appendingPathComponent("Applications")
        ]

        var results: [InstalledApplicationInfo] = []
        var seenPaths = Set<String>()

        for dir in searchDirs {
            guard let items = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for item in items where item.hasSuffix(".app") {
                let appPath = (dir as NSString).appendingPathComponent(item)
                guard !seenPaths.contains(appPath) else { continue }
                seenPaths.insert(appPath)

                guard let bundle = Bundle(path: appPath) else { continue }
                let bundleID = bundle.bundleIdentifier
                let displayName = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                    ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
                    ?? (item as NSString).deletingPathExtension
                let execPath = bundle.executablePath ?? appPath
                let signing = staticCodeSigningInfo(forPath: appPath)
                let isRunning = bundleID.map { runningBundleIDs.contains($0) } ?? false

                results.append(InstalledApplicationInfo(
                    name: displayName,
                    bundleID: bundleID,
                    appPath: appPath,
                    executablePath: execPath,
                    teamID: signing.teamID,
                    signingIdentifier: signing.identifier,
                    isRunning: isRunning
                ))
            }
        }

        return results.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    // MARK: - Private Helpers

    private func resolveBrowserProfileID(pid: Int32, parentPID: Int32) -> UUID? {
        if let direct = browserProfilePIDMap[pid] { return direct }
        var cur = parentPID
        var hops = 0
        while cur > 1 && hops < 6 {
            if let inherited = browserProfilePIDMap[cur] { return inherited }
            let next = parentProcessID(for: cur)
            if next == cur { break }
            cur = next
            hops += 1
        }
        return nil
    }

    private func executablePath(for pid: Int32) -> String {
        var buffer = [CChar](repeating: 0, count: 4096)
        let len = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard len > 0 else { return "" }
        let bytes = buffer.prefix(Int(len)).map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    private func parentProcessID(for pid: Int32) -> Int32 {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let res = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard res == size else { return 0 }
        return Int32(info.pbi_ppid)
    }

    private struct SigningInfo {
        let identifier: String?
        let teamID: String?
        let isPlatformBinary: Bool
    }

    private func codeSigningInfo(forPID pid: Int32) -> SigningInfo {
        let attrs: [CFString: Any] = [kSecGuestAttributePid: pid]
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &guest) == errSecSuccess,
              let secCode = guest else {
            return SigningInfo(identifier: nil, teamID: nil, isPlatformBinary: false)
        }
        return extractSigningInfo(from: secCode)
    }

    private func codeSigningInfo(forAuditTokenData data: Data) -> SigningInfo? {
        let attrs: [CFString: Any] = [kSecGuestAttributeAudit: data]
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &guest) == errSecSuccess,
              let secCode = guest else {
            return nil
        }
        return extractSigningInfo(from: secCode)
    }

    private func staticCodeSigningInfo(forPath path: String) -> SigningInfo {
        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let sc = staticCode else {
            return SigningInfo(identifier: nil, teamID: nil, isPlatformBinary: false)
        }
        return extractSigningInfo(fromStatic: sc)
    }

    private func extractSigningInfo(from code: SecCode) -> SigningInfo {
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let sc = staticCode else {
            return SigningInfo(identifier: nil, teamID: nil, isPlatformBinary: false)
        }
        return extractSigningInfo(fromStatic: sc)
    }

    private func extractSigningInfo(fromStatic staticCode: SecStaticCode) -> SigningInfo {
        var infoDict: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(staticCode, flags, &infoDict) == errSecSuccess,
              let dict = infoDict as? [String: Any] else {
            return SigningInfo(identifier: nil, teamID: nil, isPlatformBinary: false)
        }
        let identifier = dict[kSecCodeInfoIdentifier as String] as? String
        let teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String
        let csFlags = dict[kSecCodeInfoFlags as String] as? UInt32 ?? 0
        let isPlatform = (csFlags & 0x04000000) != 0
        return SigningInfo(identifier: identifier, teamID: teamID, isPlatformBinary: isPlatform)
    }

    private func bundleIdentifier(forExecutablePath path: String) -> String? {
        guard let range = path.range(of: ".app/") else { return nil }
        let appBundlePath = String(path[..<range.upperBound].dropLast())
        return Bundle(path: appBundlePath)?.bundleIdentifier
    }
}
