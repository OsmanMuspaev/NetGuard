import SwiftUI
import NetGuardCore

public struct MainWindowView: View {
    @Bindable var state: NetGuardAppState
    @State private var refreshTrigger = 0

    public var body: some View {
        let l10n = state.l10n
        let activeVPNCount = state.vpnProviders.filter(\.isUsableForProtectedTraffic).count
        let blockedCount = state.connections.filter { $0.state == .blocked }.count

        NavigationSplitView {
            List(selection: $state.selectedSection) {
                NavigationLink(value: SidebarSection.overview) {
                    Label(l10n.t("Overview", ru: "Обзор"), systemImage: "shield.lefthalf.filled")
                }

                Section(l10n.t("Protection", ru: "Защита")) {
                    NavigationLink(value: SidebarSection.applications) {
                        Label(l10n.t("Applications", ru: "Приложения"), systemImage: "app.badge.checkmark")
                            .badge(state.configuration.applicationRules.count)
                    }
                    NavigationLink(value: SidebarSection.browserProfiles) {
                        Label(l10n.t("Browser Profiles", ru: "Профили браузеров"), systemImage: "globe")
                            .badge(state.configuration.browserProfiles.count)
                    }
                    NavigationLink(value: SidebarSection.domainRules) {
                        Label(l10n.t("Domain Rules", ru: "Правила доменов"), systemImage: "network.badge.shield.half.filled")
                    }
                }

                Section(l10n.t("Network", ru: "Сеть")) {
                    NavigationLink(value: SidebarSection.vpnProviders) {
                        Label(l10n.t("VPN Providers", ru: "VPN-провайдеры"), systemImage: "lock.shield")
                            .badge(activeVPNCount)
                    }
                    NavigationLink(value: SidebarSection.interfaces) {
                        Label(l10n.t("Interfaces", ru: "Интерфейсы"), systemImage: "cable.connector")
                    }
                    NavigationLink(value: SidebarSection.proxies) {
                        Label(l10n.t("Proxies", ru: "Прокси"), systemImage: "arrow.triangle.branch")
                            .badge(state.configuration.proxies.count)
                    }
                    NavigationLink(value: SidebarSection.dns) {
                        Label("DNS", systemImage: "server.rack")
                    }
                }

                Section(l10n.t("Monitoring", ru: "Мониторинг")) {
                    NavigationLink(value: SidebarSection.connections) {
                        Label(l10n.t("Connections", ru: "Соединения"), systemImage: "list.bullet.rectangle")
                            .badge(blockedCount)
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
            .navigationSplitViewColumnWidth(min: 210, ideal: 230, max: 270)
        } detail: {
            VStack(spacing: 0) {
                if let banner = state.statusBannerError {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(banner)
                            .font(.callout)
                        Spacer()
                        Button(l10n.t("Dismiss", ru: "Скрыть")) {
                            withAnimation(.snappy(duration: 0.2)) {
                                state.statusBannerError = nil
                            }
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(.red.opacity(0.12))
                    .transition(.move(edge: .top).combined(with: .opacity))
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
                .id(state.selectedSection ?? .overview)
                .transition(.opacity)
                .animation(.easeInOut(duration: 0.16), value: state.selectedSection)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .animation(.snappy(duration: 0.25), value: state.statusBannerError != nil)
        }
        .preferredColorScheme(state.preferredColorScheme)
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                Button {
                    refreshTrigger += 1
                    Task { await state.refreshSnapshot() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .symbolEffect(.rotate, value: refreshTrigger)
                }
                .keyboardShortcut("r", modifiers: .command)
                .help(l10n.t("Refresh network state (⌘R)", ru: "Обновить состояние сети (⌘R)"))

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
    @State private var refreshBounce = 0

    public var body: some View {
        let l10n = state.l10n
        let protectedApps = state.configuration.applicationRules.filter { $0.isEnabled && $0.policy.requiresProtection }.count
        let activeVPNs = state.vpnProviders.filter { $0.isUsableForProtectedTraffic }.count
        let blockedConns = state.connections.filter { $0.state == .blocked }.count
        let activeConns = state.connections.filter { $0.state == .active }.count

        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // Hero Status Banner
                HStack(alignment: .center, spacing: 16) {
                    ProtectionShieldBadge(status: state.protectionStatus)

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Text(state.protectionStatus.localizedTitle(l10n))
                                .font(.title2.weight(.semibold))
                                .contentTransition(.numericText())
                            if state.configuration.globalKillSwitchActive {
                                StatusPill(
                                    title: l10n.t("Kill Switch ON", ru: "Kill Switch ВКЛ"),
                                    icon: "hand.raised.fill",
                                    color: .red
                                )
                            }
                        }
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
                            .font(.callout.weight(.medium))
                    }
                    .toggleStyle(.switch)
                    .tint(.red)
                }
                .padding(18)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(state.protectionStatus.color.opacity(0.28), lineWidth: 1)
                )
                .animation(.spring(response: 0.35, dampingFraction: 0.85), value: state.protectionStatus)

                // Interactive Metrics Grid (clicking jumps directly to the relevant section)
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 155), spacing: 12)], spacing: 12) {
                    MetricTile(
                        title: l10n.t("Protected Apps", ru: "Защищённых приложений"),
                        value: "\(protectedApps)",
                        icon: "app.badge.checkmark",
                        accent: .blue
                    ) { state.selectedSection = .applications }

                    MetricTile(
                        title: l10n.t("Verified VPNs", ru: "Подтверждённых VPN"),
                        value: "\(activeVPNs)",
                        icon: "lock.shield",
                        accent: activeVPNs > 0 ? .green : .orange
                    ) { state.selectedSection = .vpnProviders }

                    MetricTile(
                        title: l10n.t("Active Connections", ru: "Активных соединений"),
                        value: "\(activeConns)",
                        icon: "arrow.up.arrow.down",
                        accent: .blue
                    ) { state.selectedSection = .connections }

                    MetricTile(
                        title: l10n.t("Blocked Connections", ru: "Заблокированных"),
                        value: "\(blockedConns)",
                        icon: "xmark.shield",
                        accent: blockedConns > 0 ? .red : .secondary
                    ) { state.selectedSection = .connections }

                    MetricTile(
                        title: l10n.t("Configured Proxies", ru: "Прокси-серверов"),
                        value: "\(state.configuration.proxies.count)",
                        icon: "arrow.triangle.branch",
                        accent: .indigo
                    ) { state.selectedSection = .proxies }
                }

                // Quick Actions
                HStack(spacing: 10) {
                    Button {
                        refreshBounce += 1
                        Task { await state.refreshSnapshot() }
                    } label: {
                        Label(l10n.t("Refresh Network", ru: "Обновить сеть"), systemImage: "arrow.clockwise")
                            .symbolEffect(.bounce, value: refreshBounce)
                    }
                    .controlSize(.large)

                    Button {
                        state.selectedSection = .diagnostics
                        Task { await state.runDiagnostics() }
                    } label: {
                        Label(l10n.t("Run Diagnostics", ru: "Запустить диагностику"), systemImage: "stethoscope")
                    }
                    .controlSize(.large)
                    .keyboardShortcut("d", modifiers: .command)

                    if !state.extensionHealth.isFullyOperational {
                        Button {
                            state.extensionCoordinator.activateSystemExtension()
                        } label: {
                            Label(l10n.t("Activate Extension", ru: "Активировать расширение"), systemImage: "puzzlepiece.extension")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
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
            .padding(22)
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
            HStack(spacing: 10) {
                Image(systemName: state.protectionStatus.symbolName)
                    .font(.title3)
                    .foregroundStyle(state.protectionStatus.color)
                    .contentTransition(.symbolEffect(.replace))
                VStack(alignment: .leading, spacing: 1) {
                    Text("NetGuard").font(.headline)
                    Text(state.protectionStatus.localizedTitle(l10n))
                        .font(.caption)
                        .foregroundStyle(state.protectionStatus.color)
                }
                Spacer()
                Button {
                    var cfg = state.configuration
                    cfg.preferences.language = cfg.preferences.language == .russian ? .english : .russian
                    Task { await state.persistConfiguration(cfg) }
                } label: {
                    Text(state.configuration.preferences.language == .russian ? "RU" : "EN")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.quaternary, in: Capsule())
                }
                .buttonStyle(.plain)
                .help(l10n.t("Switch EN/RU", ru: "Переключить EN/RU"))
            }

            Toggle(isOn: Binding(
                get: { state.configuration.globalKillSwitchActive },
                set: { newValue in
                    var cfg = state.configuration
                    cfg.globalKillSwitchActive = newValue
                    Task { await state.persistConfiguration(cfg) }
                }
            )) {
                Label(l10n.t("Global Kill Switch", ru: "Глобальный Kill Switch"), systemImage: "hand.raised.fill")
                    .font(.callout)
            }
            .toggleStyle(.switch)
            .tint(.red)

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

            Button {
                openWindow(id: "main-dashboard")
                NSApp.activate(ignoringOtherApps: true)
            } label: {
                Label(l10n.t("Open Dashboard", ru: "Открыть панель управления"), systemImage: "macwindow")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.plain)

            Button {
                state.selectedSection = .browserProfiles
                openWindow(id: "main-dashboard")
                NSApp.activate(ignoringOtherApps: true)
            } label: {
                Label(l10n.t("Browser Profiles", ru: "Профили браузеров"), systemImage: "globe")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.plain)

            Button {
                state.selectedSection = .diagnostics
                openWindow(id: "main-dashboard")
                NSApp.activate(ignoringOtherApps: true)
                Task { await state.runDiagnostics() }
            } label: {
                Label(l10n.t("Network Diagnostics", ru: "Сетевая диагностика"), systemImage: "stethoscope")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.plain)

            Button {
                state.selectedSection = .settings
                openWindow(id: "main-dashboard")
                NSApp.activate(ignoringOtherApps: true)
            } label: {
                Label(l10n.t("Settings", ru: "Настройки"), systemImage: "gearshape")
                    .frame(maxWidth: .infinity, alignment: .leading)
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
        .padding(14)
        .frame(width: 295)
    }
}
