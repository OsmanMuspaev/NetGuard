import SwiftUI
import Observation
import NetGuardCore
import InterfaceManager
import ProcessIdentity
import VPNDiscovery
import PolicyEngine
import ProxyEngine
import DNSProtection
import RouteEngine
import BrowserIsolation
import Diagnostics
import SecureStorage

public enum SidebarSection: String, CaseIterable, Identifiable, Hashable, Sendable {
    case overview
    case applications
    case browserProfiles
    case domainRules
    case vpnProviders
    case interfaces
    case proxies
    case dns
    case connections
    case securityEvents
    case diagnostics
    case settings

    public var id: String { rawValue }
}

public typealias L10n = AppL10n

public struct AppL10n: Sendable {
    public let language: AppLanguage

    public init(language: AppLanguage) {
        self.language = language
    }

    public func t(_ en: String, ru: String) -> String {
        switch language {
        case .russian:
            return ru
        case .english:
            return en
        case .system:
            return (Locale.preferredLanguages.first?.hasPrefix("ru") ?? false) ? ru : en
        }
    }
}

@MainActor
@Observable
public final class NetGuardAppState {
    public let routeEngine: RouteEngine
    public let browserManager: BrowserProfileManager
    public let diagnosticsEngine: DiagnosticsEngine
    public let extensionCoordinator: SystemExtensionCoordinator

    public var selectedSection: SidebarSection? = .overview
    public var configuration: AppConfiguration = BuiltInRulePacks.defaultConfiguration()
    public var interfaces: [NetworkInterfaceInfo] = []
    public var vpnProviders: [VPNProviderInfo] = []
    public var installedApps: [InstalledApplicationInfo] = []
    public var connections: [ConnectionRecord] = []
    public var securityEvents: [SecurityEvent] = []
    public var protectionStatus: ProtectionStatus = .unverified
    public var extensionHealth: ExtensionHealth = ExtensionHealth()
    public var latestDiagnostics: SanitizedDiagnosticReport?
    public var isRunningDiagnostics = false
    public var showOnboarding = false
    public var statusBannerError: String?

    public var l10n: AppL10n {
        AppL10n(language: configuration.preferences.language)
    }

    public var preferredColorScheme: ColorScheme? {
        switch configuration.preferences.theme {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }

    private var refreshTask: Task<Void, Never>?

    public init() {
        let resolver = ProcessIdentityResolver()
        let engine = RouteEngine(processResolver: resolver)
        self.routeEngine = engine
        self.browserManager = BrowserProfileManager(processResolver: resolver, routeEngine: engine)
        self.diagnosticsEngine = DiagnosticsEngine(routeEngine: engine)
        self.extensionCoordinator = SystemExtensionCoordinator()
    }

    public func start() async {
        await routeEngine.bootstrap()

        let cfg = await routeEngine.currentConfiguration()
        self.configuration = cfg
        self.showOnboarding = !cfg.preferences.hasCompletedOnboarding
        self.installedApps = await routeEngine.processResolver.discoverInstalledApplications()

        await refreshSnapshot()

        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(4))
                await self?.refreshSnapshot()
            }
        }
    }

    public func refreshSnapshot() async {
        self.extensionHealth = extensionCoordinator.health
        await routeEngine.setExtensionHealth(extensionCoordinator.health)

        self.interfaces = await routeEngine.interfaceManager.allInterfaces()
        self.vpnProviders = await routeEngine.vpnDiscovery.discoverProviders()
        self.connections = await routeEngine.connections()
        self.securityEvents = await routeEngine.events()
        self.protectionStatus = await routeEngine.currentProtectionStatus()

        if await routeEngine.isConfigurationCorrupted() {
            self.statusBannerError = l10n.t(
                "Configuration integrity error detected. Fail-closed lockdown is active.",
                ru: "Обнаружено повреждение конфигурации. Активирован режим Fail-Closed."
            )
        }
    }

    public func persistConfiguration(_ updated: AppConfiguration) async {
        self.configuration = updated
        do {
            try await routeEngine.updateConfiguration(updated)
            self.statusBannerError = nil
            await refreshSnapshot()
        } catch {
            self.statusBannerError = error.localizedDescription
        }
    }

    public func addApplicationRule(_ rule: ApplicationRule) async {
        var cfg = configuration
        if !cfg.applicationRules.contains(where: { $0.bundleID != nil && $0.bundleID == rule.bundleID }) {
            cfg.applicationRules.append(rule)
            await persistConfiguration(cfg)
        }
    }

    public func updateApplicationRule(_ rule: ApplicationRule) async {
        var cfg = configuration
        if let idx = cfg.applicationRules.firstIndex(where: { $0.id == rule.id }) {
            cfg.applicationRules[idx] = rule
            await persistConfiguration(cfg)
        }
    }

    public func deleteApplicationRule(id: UUID) async {
        var cfg = configuration
        cfg.applicationRules.removeAll { $0.id == id }
        await persistConfiguration(cfg)
    }

    public func toggleTrustedVPN(providerID: String) async {
        var cfg = configuration
        if cfg.trustedVPNProviderIDs.contains(providerID) {
            cfg.trustedVPNProviderIDs.remove(providerID)
        } else {
            cfg.trustedVPNProviderIDs.insert(providerID)
        }
        await persistConfiguration(cfg)
    }

    public func addManualVPN(_ provider: VPNProviderInfo) async {
        var cfg = configuration
        cfg.manualVPNProviders.append(provider)
        cfg.trustedVPNProviderIDs.insert(provider.id)
        await persistConfiguration(cfg)
    }

    public func saveProxy(_ proxy: ProxyConfig, password: String?) async {
        var updatedProxy = proxy
        if let password, !password.isEmpty {
            do {
                let key = try await routeEngine.proxyEngine.savePassword(password, for: proxy)
                updatedProxy.keychainPasswordKey = key
                updatedProxy.requiresAuthentication = true
            } catch {
                statusBannerError = error.localizedDescription
                return
            }
        }
        var cfg = configuration
        if let idx = cfg.proxies.firstIndex(where: { $0.id == updatedProxy.id }) {
            cfg.proxies[idx] = updatedProxy
        } else {
            cfg.proxies.append(updatedProxy)
        }
        await persistConfiguration(cfg)
    }

    public func deleteProxy(_ proxy: ProxyConfig) async {
        try? await routeEngine.proxyEngine.deletePassword(for: proxy)
        var cfg = configuration
        cfg.proxies.removeAll { $0.id == proxy.id }
        await persistConfiguration(cfg)
    }

    public func testProxy(_ proxy: ProxyConfig) async {
        var boundIdx: UInt32? = nil
        if let reqVPN = proxy.requiredBaseVPNProviderID {
            guard let vpn = vpnProviders.first(where: { $0.id == reqVPN && $0.isUsableForProtectedTraffic }),
                  let idx = vpn.interfaceIndex else {
                statusBannerError = l10n.t(
                    "Required base VPN '\(reqVPN)' is not connected/verified. Direct probe blocked.",
                    ru: "Требуемый базовый VPN '\(reqVPN)' не активен. Прямая проверка заблокирована."
                )
                return
            }
            boundIdx = idx
        }
        let result = await routeEngine.proxyEngine.checkHealth(proxy: proxy, requiredInterfaceIndex: boundIdx)
        await routeEngine.setProxyReachability(result.isReachable, for: proxy.id, viaVPN: proxy.requiredBaseVPNProviderID)
        var cfg = configuration
        if let idx = cfg.proxies.firstIndex(where: { $0.id == proxy.id }) {
            cfg.proxies[idx].lastHealth = result
            await persistConfiguration(cfg)
        }
    }

    public func createBrowserProfile(
        name: String,
        browserType: BrowserEngineType,
        policy: RoutingPolicy,
        blockWebRTC: Bool,
        disableQUIC: Bool
    ) async {
        do {
            let profile = try await browserManager.createProfile(
                name: name,
                browserType: browserType,
                policy: policy,
                blockWebRTCLeaks: blockWebRTC,
                disableQUIC: disableQUIC
            )
            var cfg = configuration
            cfg.browserProfiles.append(profile)
            await persistConfiguration(cfg)
        } catch {
            statusBannerError = error.localizedDescription
        }
    }

    public func launchBrowserProfile(_ profile: BrowserProfileConfig) async {
        do {
            let result = try await browserManager.launch(profile: profile)
            var cfg = configuration
            if let idx = cfg.browserProfiles.firstIndex(where: { $0.id == profile.id }) {
                cfg.browserProfiles[idx].isRunning = true
                cfg.browserProfiles[idx].activePID = result.pid
                cfg.browserProfiles[idx].isolationVerified = result.isolationVerified
                await persistConfiguration(cfg)
            }
        } catch {
            statusBannerError = error.localizedDescription
        }
    }

    public func stopBrowserProfile(_ profile: BrowserProfileConfig) async {
        await browserManager.stop(profileID: profile.id)
        var cfg = configuration
        if let idx = cfg.browserProfiles.firstIndex(where: { $0.id == profile.id }) {
            cfg.browserProfiles[idx].isRunning = false
            cfg.browserProfiles[idx].activePID = nil
            await persistConfiguration(cfg)
        }
    }

    public func runDiagnostics() async {
        isRunningDiagnostics = true
        defer { isRunningDiagnostics = false }
        latestDiagnostics = await diagnosticsEngine.runFullDiagnostics()
    }
}
