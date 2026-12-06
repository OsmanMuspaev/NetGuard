import Foundation
import NetGuardCore
import ProcessIdentity
import RouteEngine

public struct BrowserLaunchResult: Sendable, Equatable {
    public let profileID: UUID
    public let pid: Int32
    public let userDataDirectory: String
    public let launchArguments: [String]
    public let isolationVerified: Bool
    public let verificationNote: String

    public init(
        profileID: UUID,
        pid: Int32,
        userDataDirectory: String,
        launchArguments: [String],
        isolationVerified: Bool,
        verificationNote: String
    ) {
        self.profileID = profileID
        self.pid = pid
        self.userDataDirectory = userDataDirectory
        self.launchArguments = launchArguments
        self.isolationVerified = isolationVerified
        self.verificationNote = verificationNote
    }
}

/// Manages isolated browser profiles with dedicated user-data-dir, WebRTC/QUIC hardening, and PID ancestry tracking.
public actor BrowserProfileManager {
    public let profilesRootURL: URL
    private let processResolver: ProcessIdentityResolver
    private let routeEngine: RouteEngine
    private var runningProcesses: [UUID: Process] = [:]

    public init(
        profilesRootURL: URL? = nil,
        processResolver: ProcessIdentityResolver,
        routeEngine: RouteEngine
    ) {
        self.profilesRootURL = profilesRootURL ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("NetGuard/BrowserProfiles", isDirectory: true)
        self.processResolver = processResolver
        self.routeEngine = routeEngine
    }

    public func createProfile(
        name: String,
        browserType: BrowserEngineType = .googleChrome,
        policy: RoutingPolicy = .anyTrustedVPN,
        dnsPolicy: DNSPolicyMode = .followRouteVPN,
        blockWebRTCLeaks: Bool = true,
        disableQUIC: Bool = true
    ) throws -> BrowserProfileConfig {
        let slug = sanitizeSlug(name)
        let dirURL = profilesRootURL.appendingPathComponent(slug, isDirectory: true)
        try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)

        return BrowserProfileConfig(
            name: name,
            iconName: "globe",
            browserType: browserType,
            userDataDirectory: dirURL.path,
            policy: policy,
            dnsPolicy: dnsPolicy,
            blockWebRTCLeaks: blockWebRTCLeaks,
            disableQUIC: disableQUIC,
            isRunning: false,
            activePID: nil,
            isolationVerified: false
        )
    }

    public func buildLaunchArguments(for profile: BrowserProfileConfig) -> [String] {
        var args: [String] = []
        switch profile.browserType {
        case .googleChrome, .chromium, .brave, .microsoftEdge:
            args.append("--user-data-dir=\(profile.userDataDirectory)")
            args.append("--no-first-run")
            args.append("--no-default-browser-check")
            if profile.blockWebRTCLeaks {
                args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
                args.append("--enforce-webrtc-ip-permission-check")
            }
            if profile.disableQUIC {
                args.append("--disable-quic")
            }
        case .firefox:
            args.append(contentsOf: ["-no-remote", "-profile", profile.userDataDirectory])
        }
        return args
    }

    public func launch(profile: BrowserProfileConfig) async throws -> BrowserLaunchResult {
        let appURL = URL(fileURLWithPath: profile.browserType.defaultAppPath)
        guard let bundle = Bundle(url: appURL), let executableURL = bundle.executableURL else {
            throw NetGuardError.browserIsolationFailed(
                reason: "\(profile.browserType.displayName) is not installed at \(profile.browserType.defaultAppPath)"
            )
        }

        try FileManager.default.createDirectory(
            atPath: profile.userDataDirectory,
            withIntermediateDirectories: true
        )

        let args = buildLaunchArguments(for: profile)
        let proc = Process()
        proc.executableURL = executableURL
        proc.arguments = args
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice

        do {
            try proc.run()
        } catch {
            throw NetGuardError.browserIsolationFailed(reason: "Failed to launch \(profile.browserType.displayName): \(error.localizedDescription)")
        }

        let pid = proc.processIdentifier
        runningProcesses[profile.id] = proc
        await processResolver.registerBrowserProfileProcess(pid: pid, profileID: profile.id)

        // Honest isolation verification: dedicated user-data-dir alone is not full network enforcement
        // unless the NetGuard System Extension is active to block direct connections.
        let extHealth = await routeEngine.currentExtensionHealth()
        let verified = extHealth.isFullyOperational || !profile.policy.requiresProtection
        let note = verified
            ? "Isolated process (PID \(pid)) verified under active network enforcement"
            : "Process isolated via dedicated user-data-dir (PID \(pid)), but System Extension is not active; direct network blocking is unverified"

        proc.terminationHandler = { [weak self] _ in
            Task { await self?.handleTermination(profileID: profile.id, pid: pid) }
        }

        return BrowserLaunchResult(
            profileID: profile.id,
            pid: pid,
            userDataDirectory: profile.userDataDirectory,
            launchArguments: args,
            isolationVerified: verified,
            verificationNote: note
        )
    }

    public func stop(profileID: UUID) async {
        guard let proc = runningProcesses.removeValue(forKey: profileID) else { return }
        let pid = proc.processIdentifier
        if proc.isRunning {
            proc.terminate()
        }
        await processResolver.unregisterBrowserProfileProcess(pid: pid)
    }

    public func isRunning(profileID: UUID) -> Bool {
        runningProcesses[profileID]?.isRunning ?? false
    }

    public func createLaunchShortcut(for profile: BrowserProfileConfig, destinationDirectory: URL) throws -> URL {
        let appURL = URL(fileURLWithPath: profile.browserType.defaultAppPath)
        let executablePath = Bundle(url: appURL)?.executablePath ?? profile.browserType.defaultAppPath
        let args = buildLaunchArguments(for: profile)
            .map { "'\($0.replacingOccurrences(of: "'", with: "'\\''"))'" }
            .joined(separator: " ")

        let script = """
        #!/bin/zsh
        set -euo pipefail
        "\(executablePath)" \(args) >/dev/null 2>&1 &
        """
        let shortcutURL = destinationDirectory.appendingPathComponent("NetGuard - \(sanitizeSlug(profile.name)).command")
        try script.write(to: shortcutURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: shortcutURL.path)
        return shortcutURL
    }

    private func handleTermination(profileID: UUID, pid: Int32) async {
        runningProcesses.removeValue(forKey: profileID)
        await processResolver.unregisterBrowserProfileProcess(pid: pid)
    }

    private func sanitizeSlug(_ name: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_"))
        let cleaned = name.lowercased().unicodeScalars.map { allowed.contains($0) ? Character($0) : "-" }
        let str = String(cleaned).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return str.isEmpty ? UUID().uuidString.prefix(8).lowercased() : str
    }
}
