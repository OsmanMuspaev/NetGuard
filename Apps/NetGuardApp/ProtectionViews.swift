import SwiftUI
import AppKit
import NetGuardCore
import ProcessIdentity

public struct ApplicationsView: View {
    @Bindable var state: NetGuardAppState
    @State private var searchText = ""
    @State private var showAddSheet = false
    @State private var editingRule: ApplicationRule?

    public var body: some View {
        let l10n = state.l10n
        let filtered = state.configuration.applicationRules.filter { rule in
            searchText.isEmpty ||
            rule.displayName.localizedCaseInsensitiveContains(searchText) ||
            (rule.bundleID?.localizedCaseInsensitiveContains(searchText) ?? false)
        }

        VStack(spacing: 0) {
            List {
                if filtered.isEmpty {
                    ContentUnavailableView(
                        l10n.t("No Application Rules", ru: "Нет правил приложений"),
                        systemImage: "app.badge.checkmark",
                        description: Text(l10n.t("Add applications such as Claude Desktop, Codex, Cursor, or Chrome to assign fail-closed routing policies.", ru: "Добавьте приложения (Claude Desktop, Codex, Cursor, Chrome и др.) для назначения политик маршрутизации."))
                    )
                } else {
                    ForEach(filtered) { rule in
                        HStack(spacing: 12) {
                            Image(systemName: rule.isEnabled ? "app.badge.checkmark.fill" : "app")
                                .font(.title2)
                                .foregroundStyle(rule.policy == .block ? .red : (rule.policy.requiresProtection ? .green : .secondary))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(rule.displayName).font(.body.weight(.medium))
                                Text(rule.bundleID ?? rule.executablePath ?? "Process rule")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            RoutingPolicyPicker(
                                policy: Binding(
                                    get: { rule.policy },
                                    set: { newPolicy in
                                        var updated = rule
                                        updated.policy = newPolicy
                                        Task { await state.updateApplicationRule(updated) }
                                    }
                                ),
                                vpnProviders: state.vpnProviders,
                                proxies: state.configuration.proxies,
                                l10n: l10n
                            )
                            Button {
                                editingRule = rule
                            } label: {
                                Image(systemName: "slider.horizontal.3")
                            }
                            .buttonStyle(.borderless)
                            .help(l10n.t("Advanced settings", ru: "Расширенные настройки"))

                            Button(role: .destructive) {
                                Task { await state.deleteApplicationRule(id: rule.id) }
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
        }
        .searchable(text: $searchText, prompt: l10n.t("Search applications", ru: "Поиск приложений"))
        .navigationTitle(l10n.t("Applications", ru: "Приложения"))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showAddSheet = true
                } label: {
                    Label(l10n.t("Add Application", ru: "Добавить приложение"), systemImage: "plus")
                }
            }
        }
        .sheet(isPresented: $showAddSheet) {
            AddApplicationSheet(state: state)
        }
        .sheet(item: $editingRule) { rule in
            EditApplicationRuleSheet(rule: rule, state: state)
        }
    }
}

private struct AddApplicationSheet: View {
    @Bindable var state: NetGuardAppState
    @Environment(\.dismiss) private var dismiss
    @State private var search = ""
    @State private var selectedPolicy: RoutingPolicy = .anyTrustedVPN

    var body: some View {
        let l10n = state.l10n
        let apps = state.installedApps.filter {
            search.isEmpty ||
            $0.name.localizedCaseInsensitiveContains(search) ||
            ($0.bundleID?.localizedCaseInsensitiveContains(search) ?? false)
        }

        VStack(alignment: .leading, spacing: 12) {
            Text(l10n.t("Add Application Policy", ru: "Добавить политику приложения"))
                .font(.headline)

            TextField(l10n.t("Filter installed apps...", ru: "Фильтр установленных приложений..."), text: $search)
                .textFieldStyle(.roundedBorder)

            HStack {
                Text(l10n.t("Initial Policy:", ru: "Начальная политика:"))
                RoutingPolicyPicker(
                    policy: $selectedPolicy,
                    vpnProviders: state.vpnProviders,
                    proxies: state.configuration.proxies,
                    l10n: l10n
                )
            }

            List(apps) { app in
                HStack {
                    VStack(alignment: .leading) {
                        Text(app.name).font(.body.weight(.medium))
                        Text(app.bundleID ?? app.executablePath).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(l10n.t("Add", ru: "Добавить")) {
                        let rule = ApplicationRule(
                            displayName: app.name,
                            bundleID: app.bundleID,
                            executablePath: app.executablePath,
                            policy: selectedPolicy
                        )
                        Task {
                            await state.addApplicationRule(rule)
                            dismiss()
                        }
                    }
                }
            }
            .frame(minHeight: 260)

            HStack {
                Spacer()
                Button(l10n.t("Cancel", ru: "Отмена")) { dismiss() }
            }
        }
        .padding(18)
        .frame(width: 480, height: 440)
    }
}

private struct EditApplicationRuleSheet: View {
    @State var rule: ApplicationRule
    @Bindable var state: NetGuardAppState
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let l10n = state.l10n
        Form {
            Section(rule.displayName) {
                Toggle(l10n.t("Enabled", ru: "Включено"), isOn: $rule.isEnabled)
                Toggle(l10n.t("Fail-Closed Kill Switch", ru: "Kill Switch (Fail-Closed)"), isOn: $rule.killSwitchEnabled)
                Toggle(l10n.t("Protect Child Processes", ru: "Защищать дочерние процессы"), isOn: $rule.protectChildProcesses)
                Toggle(l10n.t("Protect Background Processes", ru: "Защищать фоновые процессы"), isOn: $rule.protectBackgroundProcesses)
                Toggle(l10n.t("Allow Local Network", ru: "Разрешить локальную сеть"), isOn: $rule.allowLocalNetwork)
            }
            Section(l10n.t("Protocols & IP", ru: "Протоколы и IP")) {
                Toggle("TCP", isOn: $rule.allowTCP)
                Toggle("UDP", isOn: $rule.allowUDP)
                Picker("IP Version", selection: $rule.ipVersionPolicy) {
                    Text("IPv4 Only (Block IPv6)").tag(IPVersionPolicy.ipv4OnlyBlockIPv6)
                    Text("IPv4 & IPv6").tag(IPVersionPolicy.ipv4AndIPv6)
                    Text("IPv6 Only").tag(IPVersionPolicy.ipv6Only)
                }
                Picker("DNS", selection: $rule.dnsPolicy) {
                    ForEach(DNSPolicyMode.allCases, id: \.self) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 440, height: 420)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(l10n.t("Cancel", ru: "Отмена")) { dismiss() }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button(l10n.t("Save", ru: "Сохранить")) {
                    Task {
                        await state.updateApplicationRule(rule)
                        dismiss()
                    }
                }
            }
        }
    }
}

public struct BrowserProfilesView: View {
    @Bindable var state: NetGuardAppState
    @State private var showCreate = false
    @State private var newName = "Chrome AI"
    @State private var newBrowser: BrowserEngineType = .googleChrome
    @State private var newPolicy: RoutingPolicy = .anyTrustedVPN

    public var body: some View {
        let l10n = state.l10n
        List {
            if state.configuration.browserProfiles.isEmpty {
                ContentUnavailableView(
                    l10n.t("No Browser Profiles", ru: "Нет браузерных профилей"),
                    systemImage: "globe",
                    description: Text(l10n.t("Create isolated browser environments with dedicated user-data-dir, WebRTC leak protection, and per-profile VPN/proxy policies.", ru: "Создавайте изолированные браузерные окружения с отдельным user-data-dir, защитой WebRTC и индивидуальными политиками VPN/прокси."))
                )
            } else {
                ForEach(state.configuration.browserProfiles) { profile in
                    HStack(spacing: 12) {
                        Image(systemName: profile.iconName)
                            .font(.title2)
                            .foregroundStyle(profile.isRunning ? .green : .secondary)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(profile.name).font(.body.weight(.medium))
                                if profile.isRunning {
                                    StatusPill(
                                        title: profile.isolationVerified ? l10n.t("Isolated", ru: "Изолирован") : l10n.t("Unverified Isolation", ru: "Изоляция не подтверждена"),
                                        icon: profile.isolationVerified ? "checkmark.shield.fill" : "exclamationmark.triangle.fill",
                                        color: profile.isolationVerified ? .green : .orange
                                    )
                                }
                            }
                            Text("\(profile.browserType.displayName) • \(profile.policy.displayName) • WebRTC: \(profile.blockWebRTCLeaks ? "Protected" : "Standard") • QUIC: \(profile.disableQUIC ? "Off" : "On")")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if profile.isRunning {
                            Button(l10n.t("Stop", ru: "Остановить")) {
                                Task { await state.stopBrowserProfile(profile) }
                            }
                        } else {
                            Button(l10n.t("Launch", ru: "Запустить")) {
                                Task { await state.launchBrowserProfile(profile) }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .navigationTitle(l10n.t("Browser Profiles", ru: "Профили браузеров"))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showCreate = true
                } label: {
                    Label(l10n.t("Create Profile", ru: "Создать профиль"), systemImage: "plus")
                }
            }
        }
        .sheet(isPresented: $showCreate) {
            VStack(alignment: .leading, spacing: 14) {
                Text(l10n.t("New Isolated Browser Profile", ru: "Новый изолированный профиль браузера"))
                    .font(.headline)
                TextField(l10n.t("Profile Name", ru: "Название профиля"), text: $newName)
                    .textFieldStyle(.roundedBorder)
                Picker(l10n.t("Browser", ru: "Браузер"), selection: $newBrowser) {
                    ForEach(BrowserEngineType.allCases, id: \.self) { b in
                        Text(b.displayName).tag(b)
                    }
                }
                HStack {
                    Text(l10n.t("Routing Policy:", ru: "Политика маршрутизации:"))
                    RoutingPolicyPicker(
                        policy: $newPolicy,
                        vpnProviders: state.vpnProviders,
                        proxies: state.configuration.proxies,
                        l10n: l10n
                    )
                }
                HStack {
                    Spacer()
                    Button(l10n.t("Cancel", ru: "Отмена")) { showCreate = false }
                    Button(l10n.t("Create", ru: "Создать")) {
                        Task {
                            await state.createBrowserProfile(name: newName, browserType: newBrowser, policy: newPolicy, blockWebRTC: true, disableQUIC: true)
                            showCreate = false
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(20)
            .frame(width: 420)
        }
    }
}

public struct DomainRulesView: View {
    @Bindable var state: NetGuardAppState

    public var body: some View {
        let l10n = state.l10n
        List {
            ForEach(state.configuration.domainRuleGroups) { group in
                Section {
                    ForEach(group.rules) { rule in
                        HStack {
                            Text(rule.pattern).font(.system(.body, design: .monospaced))
                            Spacer()
                            Text(rule.matchType.rawValue)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            StatusPill(title: rule.policy.displayName, icon: "shield", color: rule.policy.requiresProtection ? .blue : .secondary)
                        }
                    }
                } header: {
                    HStack {
                        Text(group.name).font(.headline)
                        Spacer()
                        Toggle("", isOn: Binding(
                            get: { group.isEnabled },
                            set: { enabled in
                                var cfg = state.configuration
                                if let idx = cfg.domainRuleGroups.firstIndex(where: { $0.id == group.id }) {
                                    cfg.domainRuleGroups[idx].isEnabled = enabled
                                    Task { await state.persistConfiguration(cfg) }
                                }
                            }
                        ))
                        .labelsHidden()
                    }
                }
            }
        }
        .navigationTitle(l10n.t("Domain Rules", ru: "Правила доменов"))
    }
}
