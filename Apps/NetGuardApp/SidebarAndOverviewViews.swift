import SwiftUI
import NetGuardCore

public struct MainWindowView: View {
    @Bindable var state: NetGuardAppState

    public var body: some View {
        let l10n = state.l10n
        NavigationSplitView {
            List(selection: $state.selectedSection) {
                NavigationLink(value: SidebarSection.overview) {
                    Label(l10n.t("Overview", ru: "Обзор"), systemImage: "shield.lefthalf.filled")
                }

                Section(l10n.t("Protection", ru: "Защита")) {
                    NavigationLink(value: SidebarSection.applications) {
                        Label(l10n.t("Applications", ru: "Приложения"), systemImage: "app.badge.checkmark")
                    }
                    NavigationLink(value: SidebarSection.browserProfiles) {
                        Label(l10n.t("Browser Profiles", ru: "Профили браузеров"), systemImage: "globe")
                    }
                    NavigationLink(value: SidebarSection.domainRules) {
                        Label(l10n.t("Domain Rules", ru: "Правила доменов"), systemImage: "network.badge.shield.half.filled")
                    }
                }

                Section(l10n.t("Network", ru: "Сеть")) {
                    NavigationLink(value: SidebarSection.vpnProviders) {
                        Label(l10n.t("VPN Providers", ru: "VPN-провайдеры"), systemImage: "lock.shield")
                    }
                    NavigationLink(value: SidebarSection.interfaces) {
                        Label(l10n.t("Interfaces", ru: "Интерфейсы"), systemImage: "cable.connector")
                    }
                    NavigationLink(value: SidebarSection.proxies) {
                        Label(l10n.t("Proxies", ru: "Прокси"), systemImage: "arrow.triangle.branch")
                    }
                    NavigationLink(value: SidebarSection.dns) {
                        Label("DNS", systemImage: "server.rack")
                    }
                }

                Section(l10n.t("Monitoring", ru: "Мониторинг")) {
                    NavigationLink(value: SidebarSection.connections) {
                        Label(l10n.t("Connections", ru: "Соединения"), systemImage: "list.bullet.rectangle")
                    }
                    NavigationLink(value: SidebarSection.securityEvents) {
                        Label(l10n.t("Security Events", ru: "События безопасности"), systemImage: "exclamationmark.bubble")
                    }
                    NavigationLink(value: SidebarSection.diagnostics) {
                        Label(l10n.t("Diagnostics", ru: "Диагностика"), systemImage: "stethoscope")
                    }
                }

                Section {
                    NavigationLink(value: SidebarSection.settings) {
                        Label(l10n.t("Settings", ru: "Настройки"), systemImage: "gearshape")
                    }
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 200, ideal: 220, max: 260)
        } detail: {
            VStack(spacing: 0) {
                if let banner = state.statusBannerError {
                    HStack {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(banner)
                            .font(.callout)
                        Spacer()
                        Button(l10n.t("Dismiss", ru: "Скрыть")) {
                            state.statusBannerError = nil
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(10)
                    .background(.red.opacity(0.12))
                }

                Group {
                    switch state.selectedSection ?? .overview {
                    case .overview:
                        OverviewView(state: state)
                    case .applications:
                        ApplicationsView(state: state)
                    case .browserProfiles:
                        BrowserProfilesView(state: state)
                    case .domainRules:
                        DomainRulesView(state: state)
                    case .vpnProviders:
                        VPNProvidersView(state: state)
                    case .interfaces:
                        InterfacesView(state: state)
                    case .proxies:
                        ProxiesView(state: state)
                    case .dns:
                        DNSView(state: state)
                    case .connections:
                        ConnectionsView(state: state)
                    case .securityEvents:
                        SecurityEventsView(state: state)
                    case .diagnostics:
                        DiagnosticsView(state: state)
                    case .settings:
                        SettingsView(state: state)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .preferredColorScheme(state.preferredColorScheme)
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Menu {
                    Button("English") {
                        var cfg = state.configuration
                        cfg.preferences.language = .english
                        Task { await state.persistConfiguration(cfg) }
                    }
                    Button("Русский") {
                        var cfg = state.configuration
                        cfg.preferences.language = .russian
                        Task { await state.persistConfiguration(cfg) }
                    }
                    Divider()
                    Button(l10n.t("System Default", ru: "Системный")) {
                        var cfg = state.configuration
                        cfg.preferences.language = .system
                        Task { await state.persistConfiguration(cfg) }
                    }
                } label: {
                    Label(
                        state.configuration.preferences.language == .russian ? "RU" :
                            (state.configuration.preferences.language == .english ? "EN" : l10n.t("EN", ru: "RU")),
                        systemImage: "globe"
                    )
                }
                .help(l10n.t("Switch interface language (English / Russian)", ru: "Переключить язык интерфейса (English / Русский)"))
            }
        }
        .sheet(isPresented: $state.showOnboarding) {
            OnboardingView(state: state)
        }
    }
}

public struct OverviewView: View {
    @Bindable var state: NetGuardAppState

    public var body: some View {
        let l10n = state.l10n
        let protectedApps = state.configuration.applicationRules.filter { $0.isEnabled && $0.policy.requiresProtection }.count
        let activeVPNs = state.vpnProviders.filter { $0.isUsableForProtectedTraffic }.count
        let blockedConns = state.connections.filter { $0.state == .blocked }.count
        let activeConns = state.connections.filter { $0.state == .active }.count

        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // Header Status Row
                HStack(alignment: .center, spacing: 14) {
                    Image(systemName: state.protectionStatus.symbolName)
                        .font(.system(size: 36))
                        .foregroundStyle(state.protectionStatus.color)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(state.protectionStatus.localizedTitle(l10n))
                            .font(.title2.weight(.semibold))
                        Text(state.extensionHealth.statusDetail)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Toggle(isOn: Binding(
                        get: { state.configuration.globalKillSwitchActive },
                        set: { newValue in
                            var cfg = state.configuration
                            cfg.globalKillSwitchActive = newValue
                            Task { await state.persistConfiguration(cfg) }
                        }
                    )) {
                        Label(l10n.t("Global Kill Switch", ru: "Глобальный Kill Switch"), systemImage: "hand.raised.fill")
                    }
                    .toggleStyle(.switch)
                }
                .padding(16)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                // Key Metrics Grid
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 155), spacing: 12)], spacing: 12) {
                    MetricTile(
                        title: l10n.t("Protected Apps", ru: "Защищённых приложений"),
                        value: "\(protectedApps)",
                        icon: "app.badge.checkmark",
                        accent: .blue
                    )
                    MetricTile(
                        title: l10n.t("Verified VPNs", ru: "Подтверждённых VPN"),
                        value: "\(activeVPNs)",
                        icon: "lock.shield",
                        accent: activeVPNs > 0 ? .green : .orange
                    )
                    MetricTile(
                        title: l10n.t("Active Connections", ru: "Активных соединений"),
                        value: "\(activeConns)",
                        icon: "arrow.up.arrow.down",
                        accent: .blue
                    )
                    MetricTile(
                        title: l10n.t("Blocked Connections", ru: "Заблокированных"),
                        value: "\(blockedConns)",
                        icon: "xmark.shield",
                        accent: blockedConns > 0 ? .red : .secondary
                    )
                    MetricTile(
                        title: l10n.t("Configured Proxies", ru: "Прокси-серверов"),
                        value: "\(state.configuration.proxies.count)",
                        icon: "arrow.triangle.branch",
                        accent: .indigo
                    )
                }

                // Quick Actions
                HStack(spacing: 10) {
                    Button {
                        Task { await state.refreshSnapshot() }
                    } label: {
                        Label(l10n.t("Refresh Network", ru: "Обновить сеть"), systemImage: "arrow.clockwise")
                    }
                    Button {
                        state.selectedSection = .diagnostics
                        Task { await state.runDiagnostics() }
                    } label: {
                        Label(l10n.t("Run Diagnostics", ru: "Запустить диагностику"), systemImage: "stethoscope")
                    }
                    if !state.extensionHealth.isFullyOperational {
                        Button {
                            state.extensionCoordinator.activateSystemExtension()
                        } label: {
                            Label(l10n.t("Activate Extension", ru: "Активировать расширение"), systemImage: "puzzlepiece.extension")
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                // Active VPNs Summary
                GroupBox(l10n.t("Detected VPN Providers", ru: "Обнаруженные VPN-провайдеры")) {
                    if state.vpnProviders.isEmpty {
                        Text(l10n.t("No VPN clients detected yet.", ru: "VPN-клиенты не обнаружены."))
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    } else {
                        VStack(spacing: 8) {
                            ForEach(state.vpnProviders) { vpn in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(vpn.name).font(.body.weight(.medium))
                                        Text("\(vpn.vpnProtocol ?? "VPN") • \(vpn.interfaceName ?? l10n.t("No interface", ru: "Нет интерфейса"))")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    StatusPill(
                                        title: vpn.verificationStatus.rawValue.capitalized,
                                        icon: vpn.verificationStatus.symbolName,
                                        color: vpn.verificationStatus.color
                                    )
                                }
                                if vpn.id != state.vpnProviders.last?.id { Divider() }
                            }
                        }
                        .padding(6)
                    }
                }

                // Recent Security Events
                GroupBox(l10n.t("Recent Security Events", ru: "Последние события безопасности")) {
                    if state.securityEvents.isEmpty {
                        Text(l10n.t("No security events recorded.", ru: "События безопасности отсутствуют."))
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    } else {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(state.securityEvents.prefix(5)) { ev in
                                HStack(alignment: .top) {
                                    Circle()
                                        .fill(ev.severity == .critical ? Color.red : (ev.severity == .warning ? Color.orange : Color.blue))
                                        .frame(width: 8, height: 8)
                                        .padding(.top, 5)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(ev.title).font(.callout.weight(.medium))
                                        Text(ev.message).font(.caption).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Text(ev.timestamp, style: .time)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                if ev.id != state.securityEvents.prefix(5).last?.id { Divider() }
                            }
                        }
                        .padding(6)
                    }
                }
            }
            .padding(20)
        }
        .navigationTitle(l10n.t("Overview", ru: "Обзор"))
    }
}

public struct MenuBarContentView: View {
    @Bindable var state: NetGuardAppState
    @Environment(\.openWindow) private var openWindow

    public var body: some View {
        let l10n = state.l10n
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(systemName: state.protectionStatus.symbolName)
                    .foregroundStyle(state.protectionStatus.color)
                VStack(alignment: .leading, spacing: 1) {
                    Text("NetGuard").font(.headline)
                    Text(state.protectionStatus.localizedTitle(l10n))
                        .font(.caption)
                        .foregroundStyle(state.protectionStatus.color)
                }
                Spacer()
            }

            Divider()

            Text(l10n.t("VPN Connections", ru: "VPN-подключения"))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            if state.vpnProviders.isEmpty {
                Text(l10n.t("None detected", ru: "Не обнаружены"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(state.vpnProviders.prefix(5)) { vpn in
                    HStack {
                        Text(vpn.name).font(.callout)
                        Spacer()
                        Text(vpn.connectionStatus.rawValue.capitalized)
                            .font(.caption)
                            .foregroundStyle(vpn.isUsableForProtectedTraffic ? .green : .secondary)
                    }
                }
            }

            if !state.configuration.applicationRules.isEmpty {
                Divider()
                Text(l10n.t("Protected Applications", ru: "Защищённые приложения"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                ForEach(state.configuration.applicationRules.prefix(5)) { app in
                    HStack {
                        Text(app.displayName).font(.callout)
                        Spacer()
                        Text(app.policy.displayName)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Divider()

            Button(l10n.t("Open Dashboard", ru: "Открыть панель управления")) {
                openWindow(id: "main-dashboard")
                NSApp.activate(ignoringOtherApps: true)
            }
            .buttonStyle(.plain)

            Button(l10n.t("Browser Profiles", ru: "Профили браузеров")) {
                state.selectedSection = .browserProfiles
                openWindow(id: "main-dashboard")
                NSApp.activate(ignoringOtherApps: true)
            }
            .buttonStyle(.plain)

            Button(l10n.t("Network Diagnostics", ru: "Сетевая диагностика")) {
                state.selectedSection = .diagnostics
                openWindow(id: "main-dashboard")
                NSApp.activate(ignoringOtherApps: true)
                Task { await state.runDiagnostics() }
            }
            .buttonStyle(.plain)

            Button(l10n.t("Settings", ru: "Настройки")) {
                state.selectedSection = .settings
                openWindow(id: "main-dashboard")
                NSApp.activate(ignoringOtherApps: true)
            }
            .buttonStyle(.plain)

            Divider()

            Button(l10n.t("Quit Interface", ru: "Закрыть интерфейс")) {
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)

            Text(l10n.t("Closing the interface does not disable system protection.", ru: "Закрытие интерфейса не отключает системную защиту."))
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(width: 280)
    }
}
