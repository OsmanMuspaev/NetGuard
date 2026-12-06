import Foundation
import NetworkExtension
import SystemExtensions
import ServiceManagement
import NetGuardCore

/// Manages macOS System Extension activation, NETransparentProxyManager configuration,
/// and SMAppService login item registration without bypassing macOS security prompts.
@MainActor
public final class SystemExtensionCoordinator: NSObject, OSSystemExtensionRequestDelegate {
    public static let extensionBundleIdentifier = "com.netguard.macos.extension"

    public private(set) var lastStatusMessage: String = "System Extension not activated"
    public private(set) var currentState: ExtensionActivationState = .notInstalled
    private var onStateChange: ((ExtensionHealth) -> Void)?

    public var health: ExtensionHealth {
        ExtensionHealth(
            transparentProxyState: currentState,
            contentFilterState: currentState,
            dnsProxyState: currentState,
            backgroundServiceRunning: currentState == .active,
            lastHeartbeat: currentState == .active ? Date() : nil,
            statusDetail: lastStatusMessage
        )
    }

    public func setStateChangeHandler(_ handler: @escaping (ExtensionHealth) -> Void) {
        self.onStateChange = handler
    }

    public func activateSystemExtension() {
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        request.delegate = self
        currentState = .awaitingUserApproval
        lastStatusMessage = "Activation requested. Approve in System Settings > Login Items & Extensions."
        emitHealth()
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    public func deactivateSystemExtension() {
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        request.delegate = self
        lastStatusMessage = "Deactivation requested."
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    public func refreshExtensionStatus() async -> ExtensionHealth {
        // Check actual installed NETransparentProxyManager configurations
        do {
            let managers = try await NETransparentProxyManager.loadAllFromPreferences()
            if let active = managers.first(where: { $0.isEnabled && $0.connection.status == .connected }) {
                _ = active
                currentState = .active
                lastStatusMessage = "Transparent Proxy active and connected"
            } else if managers.first != nil {
                currentState = .awaitingUserApproval
                lastStatusMessage = "Transparent Proxy installed but not connected"
            } else if currentState != .unavailableSigningRequired {
                currentState = .notInstalled
                lastStatusMessage = "System Extension not installed. Requires Apple Developer Program signing."
            }
        } catch {
            currentState = .unavailableSigningRequired
            lastStatusMessage = "Network Extension entitlement unavailable in current signing profile: \(error.localizedDescription)"
        }
        let health = buildHealth()
        onStateChange?(health)
        return health
    }

    public func setLaunchAtLogin(enabled: Bool) throws {
        if enabled {
            try SMAppService.mainApp.register()
        } else {
            try SMAppService.mainApp.unregister()
        }
    }

    public func isLaunchAtLoginEnabled() -> Bool {
        SMAppService.mainApp.status == .enabled
    }

    // MARK: - OSSystemExtensionRequestDelegate

    nonisolated public func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated public func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            self.currentState = .awaitingUserApproval
            self.lastStatusMessage = "Waiting for user approval in System Settings > General > Login Items & Extensions."
            self.emitHealth()
        }
    }

    nonisolated public func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        Task { @MainActor in
            switch result {
            case .completed:
                self.currentState = .active
                self.lastStatusMessage = "System Extension activated successfully."
            case .willCompleteAfterReboot:
                self.currentState = .awaitingUserApproval
                self.lastStatusMessage = "System Extension will finish activation after macOS reboot."
            @unknown default:
                self.currentState = .error
                self.lastStatusMessage = "Unknown System Extension result."
            }
            self.emitHealth()
        }
    }

    nonisolated public func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in
            let nsErr = error as NSError
            if nsErr.code == OSSystemExtensionError.missingEntitlement.rawValue ||
               nsErr.code == OSSystemExtensionError.codeSignatureInvalid.rawValue {
                self.currentState = .unavailableSigningRequired
                self.lastStatusMessage = "Requires paid Apple Developer Program signing with Network Extension entitlements."
            } else {
                self.currentState = .error
                self.lastStatusMessage = "System Extension error: \(error.localizedDescription)"
            }
            self.emitHealth()
        }
    }

    private func buildHealth() -> ExtensionHealth {
        ExtensionHealth(
            transparentProxyState: currentState,
            contentFilterState: currentState,
            dnsProxyState: currentState,
            backgroundServiceRunning: currentState == .active,
            lastHeartbeat: currentState == .active ? Date() : nil,
            statusDetail: lastStatusMessage
        )
    }

    private func emitHealth() {
        onStateChange?(buildHealth())
    }
}
