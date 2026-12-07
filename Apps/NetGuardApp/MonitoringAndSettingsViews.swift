import SwiftUI
import AppKit
import NetGuardCore
import Diagnostics

public struct ConnectionsView: View {
    @Bindable var state: NetGuardAppState
    @State private var searchText = ""
    @State private var onlyBlocked = false

    public var body: some View {
        let l10n = state.l10n
        let filtered = state.connections.filter { conn in
            (!onlyBlocked || conn.state == .blocked) &&
            (searchText.isEmpty ||
             conn.applicationName.localizedCaseInsensitiveContains(searchText) ||
             (conn.destinationHost?.localizedCaseInsensitiveContains(searchText) ?? false) ||
             conn.destinationIP.localizedCaseInsensitiveContains(searchText))
        }

        List {
            if filtered.isEmpty {
                ContentUnavailableView(
                    l10n.t("No Connections Recorded", ru: "Соединения не зафиксированы"),
                    systemImage: "list.bullet.rectangle",
                    description: Text(l10n.t("Live connections evaluated by NetGuard appear here. Payloads, cookies, and auth headers are never logged.", ru: "Здесь отображаются соединения, обработанные NetGuard. Содержимое запросов, cookies и токены не сохраняются."))
                )
            } else {
                ForEach(filtered) { conn in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 8) {
                                Text(conn.applicationName).font(.body.weight(.medium))
                                Text("PID \(conn.processID)").font(.caption2).foregroundStyle(.secondary)
                            }
                            Text("\(conn.destinationHost ?? conn.destinationIP):\(conn.destinationPort) (\(conn.transportProtocol.rawValue.uppercased()))")
                                .font(.caption.monospaced())
                            Text("\(conn.policyName) → \(conn.routeDescription)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            if let reason = conn.blockReason {
                                Text(reason).font(.caption2).foregroundStyle(.red)
                            }
                        }
                        Spacer()
                        StatusPill(
                            title: conn.state.rawValue.capitalized,
                            icon: conn.state == .blocked ? "xmark.shield.fill" : "checkmark.circle.fill",
                            color: conn.state == .blocked ? .red : .green
                        )
                    }
                    .padding(.vertical, 3)
                }
            }
        }
        .searchable(text: $searchText, prompt: l10n.t("Filter by app, host, or IP", ru: "Фильтр по приложению, хосту или IP"))
        .navigationTitle(l10n.t("Connections", ru: "Соединения"))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Toggle(l10n.t("Blocked Only", ru: "Только заблокированные"), isOn: $onlyBlocked)
            }
        }
    }
}

public struct SecurityEventsView: View {
    @Bindable var state: NetGuardAppState

    public var body: some View {
        let l10n = state.l10n
        List {
            if state.securityEvents.isEmpty {
                ContentUnavailableView(
                    l10n.t("No Security Events", ru: "Нет событий безопасности"),
                    systemImage: "exclamationmark.bubble"
                )
            } else {
                ForEach(state.securityEvents) { ev in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: ev.severity == .critical ? "exclamationmark.octagon.fill" : (ev.severity == .warning ? "exclamationmark.triangle.fill" : "info.circle.fill"))
                            .foregroundStyle(ev.severity == .critical ? .red : (ev.severity == .warning ? .orange : .blue))
                        VStack(alignment: .leading, spacing: 3) {
                            Text(ev.title).font(.body.weight(.medium))
                            Text(ev.message).font(.callout).foregroundStyle(.secondary)
                            HStack(spacing: 8) {
                                Text(ev.kind.rawValue).font(.caption2.monospaced()).foregroundStyle(.secondary)
                                if let iface = ev.relatedInterface {
                                    Text("iface: \(iface)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                                }
                            }
                        }
                        Spacer()
                        Text(ev.timestamp, style: .time)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 3)
                }
            }
        }
        .navigationTitle(l10n.t("Security Events", ru: "События безопасности"))
    }
}

public struct DiagnosticsView: View {
    @Bindable var state: NetGuardAppState
    @State private var exportSuccessMessage: String?

    public var body: some View {
        let l10n = state.l10n
        VStack(alignment: .leading, spacing: 0) {
            if let report = state.latestDiagnostics {
                List {
                    Section(l10n.t("Diagnostic Checks", ru: "Проверки диагностики")) {
                        ForEach(report.checks) { check in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(check.title).font(.body.weight(.medium))
                                    Spacer()
                                    StatusPill(
                                        title: check.status.rawValue.uppercased(),
                                        icon: check.status == .pass ? "checkmark.circle.fill" : (check.status == .fail ? "xmark.circle.fill" : "exclamationmark.circle.fill"),
                                        color: check.status == .pass ? .green : (check.status == .fail ? .red : (check.status == .warning ? .orange : .secondary))
                                    )
                                }
                                Text(check.summary).font(.callout).foregroundStyle(.secondary)
                                ForEach(check.details, id: \.self) { detail in
                                    Text("• \(detail)").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }

                    Section(l10n.t("Active Interfaces", ru: "Активные интерфейсы")) {
                        ForEach(report.activeInterfaceSummary, id: \.self) { line in
                            Text(line).font(.caption.monospaced())
                        }
                    }
                }
            } else {
                ContentUnavailableView(
                    l10n.t("Network Diagnostics", ru: "Сетевая диагностика"),
                    systemImage: "stethoscope",
                    description: Text(l10n.t("Run diagnostics to verify VPN attribution, DNS/IPv6 leak protection, proxy chains, and System Extension status.", ru: "Запустите диагностику для проверки VPN, защиты от утечек DNS/IPv6, цепочек прокси и состояния системного расширения."))
                )
            }

            if let msg = exportSuccessMessage {
                Text(msg)
                    .font(.caption)
                    .foregroundStyle(.green)
                    .padding(10)
            }
        }
        .navigationTitle(l10n.t("Diagnostics", ru: "Диагностика"))
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    Task { await state.runDiagnostics() }
                } label: {
                    Label(l10n.t("Run Diagnostics", ru: "Запустить диагностику"), systemImage: "play.fill")
                }
                .disabled(state.isRunningDiagnostics)

                if let report = state.latestDiagnostics {
                    Button {
                        exportReport(report)
                    } label: {
                        Label(l10n.t("Export Sanitized JSON", ru: "Экспорт отчёта"), systemImage: "square.and.arrow.up")
                    }
                }
            }
        }
    }

    private func exportReport(_ report: SanitizedDiagnosticReport) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "netguard-diagnostics.json"
        panel.allowedContentTypes = [.json]
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                if let data = try? await state.diagnosticsEngine.exportSanitizedJSON(report: report) {
                    try? data.write(to: url, options: [.atomic])
                    exportSuccessMessage = "Saved sanitized report to \(url.lastPathComponent)"
                }
            }
        }
    }
}

public struct SettingsView: View {
    @Bindable var state: NetGuardAppState
    @State private var showDeactivateConfirm = false

    public var body: some View {
        let l10n = state.l10n
        Form {
            Section(l10n.t("Appearance & Language", ru: "Язык и оформление")) {
                Picker(l10n.t("Language", ru: "Язык"), selection: Binding(
                    get: { state.configuration.preferences.language },
                    set: { lang in
                        var cfg = state.configuration
                        cfg.preferences.language = lang
                        Task { await state.persistConfiguration(cfg) }
                    }
                )) {
                    Text(l10n.t("System", ru: "Системный")).tag(AppLanguage.system)
                    Text("English").tag(AppLanguage.english)
                    Text("Русский").tag(AppLanguage.russian)
                }

                Picker(l10n.t("Theme", ru: "Тема"), selection: Binding(
                    get: { state.configuration.preferences.theme },
                    set: { theme in
                        var cfg = state.configuration
                        cfg.preferences.theme = theme
                        Task { await state.persistConfiguration(cfg) }
                    }
                )) {
                    Text(l10n.t("System", ru: "Системная")).tag(AppTheme.system)
                    Text(l10n.t("Light", ru: "Светлая")).tag(AppTheme.light)
                    Text(l10n.t("Dark", ru: "Тёмная")).tag(AppTheme.dark)
                }
            }

            Section(l10n.t("Protection Defaults", ru: "Политика по умолчанию")) {
                Picker(l10n.t("Unknown Applications", ru: "Неизвестные приложения"), selection: Binding(
                    get: { state.configuration.preferences.defaultPolicy },
                    set: { policy in
                        var cfg = state.configuration
                        cfg.preferences.defaultPolicy = policy
                        Task { await state.persistConfiguration(cfg) }
                    }
                )) {
                    Text(l10n.t("Direct", ru: "Напрямую (Direct)")).tag(RoutingPolicy.direct)
                    Text(l10n.t("Any Trusted VPN", ru: "Любой доверенный VPN")).tag(RoutingPolicy.anyTrustedVPN)
                    Text(l10n.t("Block", ru: "Блокировать")).tag(RoutingPolicy.block)
                }

                Toggle(l10n.t("Launch at Login", ru: "Запускать при входе"), isOn: Binding(
                    get: { state.configuration.preferences.launchAtLogin },
                    set: { enabled in
                        try? state.extensionCoordinator.setLaunchAtLogin(enabled: enabled)
                        var cfg = state.configuration
                        cfg.preferences.launchAtLogin = enabled
                        Task { await state.persistConfiguration(cfg) }
                    }
                ))
            }

            Section(l10n.t("System Components & Recovery", ru: "Системные компоненты и восстановление")) {
                HStack {
                    Text(l10n.t("System Extension", ru: "Системное расширение"))
                    Spacer()
                    Text(state.extensionHealth.transparentProxyState.rawValue)
                        .foregroundStyle(.secondary)
                }
                HStack(spacing: 12) {
                    Button(l10n.t("Activate Extension", ru: "Активировать расширение")) {
                        state.extensionCoordinator.activateSystemExtension()
                    }
                    Button(l10n.t("Deactivate Extension", ru: "Деактивировать"), role: .destructive) {
                        showDeactivateConfirm = true
                    }
                    Button(l10n.t("Re-open Onboarding", ru: "Повторить настройку")) {
                        state.showOnboarding = true
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(l10n.t("Settings", ru: "Настройки"))
        .alert(l10n.t("Deactivate System Protection?", ru: "Отключить системную защиту?"), isPresented: $showDeactivateConfirm) {
            Button(l10n.t("Cancel", ru: "Отмена"), role: .cancel) {}
            Button(l10n.t("Deactivate", ru: "Отключить"), role: .destructive) {
                state.extensionCoordinator.deactivateSystemExtension()
            }
        } message: {
            Text(l10n.t(
                "Deactivating the NetGuard System Extension means protected applications may gain direct internet access through your physical interface.",
                ru: "После отключения системного расширения NetGuard защищённые приложения смогут получить прямой выход в интернет через ваш физический интерфейс."
            ))
        }
    }
}
