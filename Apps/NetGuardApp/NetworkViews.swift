import SwiftUI
import NetGuardCore

public struct VPNProvidersView: View {
    @Bindable var state: NetGuardAppState
    @State private var showManualSheet = false
    @State private var manualName = ""
    @State private var manualInterface = "utun4"

    public var body: some View {
        let l10n = state.l10n
        List {
            if state.vpnProviders.isEmpty {
                ContentUnavailableView(
                    l10n.t("No VPN Providers Detected", ru: "VPN-провайдеры не обнаружены"),
                    systemImage: "lock.shield",
                    description: Text(l10n.t("Install or start AmneziaVPN, Happ, WireGuard, OpenVPN, or register a manual VPN provider.", ru: "Установите или запустите AmneziaVPN, Happ, WireGuard, OpenVPN либо зарегистрируйте провайдера вручную."))
                )
            } else {
                ForEach(state.vpnProviders) { vpn in
                    HStack(spacing: 12) {
                        Image(systemName: vpn.isUsableForProtectedTraffic ? "lock.shield.fill" : "lock.shield")
                            .font(.title2)
                            .foregroundStyle(vpn.verificationStatus.color)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 8) {
                                Text(vpn.name).font(.body.weight(.medium))
                                StatusPill(
                                    title: vpn.verificationStatus.rawValue.capitalized,
                                    icon: vpn.verificationStatus.symbolName,
                                    color: vpn.verificationStatus.color
                                )
                            }
                            Text("\(vpn.vpnProtocol ?? "VPN") • \(vpn.connectionStatus.rawValue.capitalized) • \(vpn.interfaceName ?? l10n.t("No interface", ru: "Нет интерфейса")) \(vpn.ipv4Address.map { "(\($0))" } ?? "")")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if let evidence = vpn.verificationEvidence.last {
                                Text(evidence)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        Toggle(l10n.t("Trusted", ru: "Доверенный"), isOn: Binding(
                            get: { state.configuration.trustedVPNProviderIDs.contains(vpn.id) },
                            set: { _ in Task { await state.toggleTrustedVPN(providerID: vpn.id) } }
                        ))
                        .toggleStyle(.switch)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .navigationTitle(l10n.t("VPN Providers", ru: "VPN-провайдеры"))
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    Task { await state.refreshSnapshot() }
                } label: {
                    Label(l10n.t("Refresh", ru: "Обновить"), systemImage: "arrow.clockwise")
                }
                Button {
                    showManualSheet = true
                } label: {
                    Label(l10n.t("Register Manual VPN", ru: "Добавить вручную"), systemImage: "plus")
                }
            }
        }
        .sheet(isPresented: $showManualSheet) {
            VStack(alignment: .leading, spacing: 12) {
                Text(l10n.t("Register Manual VPN Provider", ru: "Регистрация VPN вручную")).font(.headline)
                TextField(l10n.t("Provider Name", ru: "Название провайдера"), text: $manualName).textFieldStyle(.roundedBorder)
                TextField(l10n.t("Interface (e.g. utun4)", ru: "Интерфейс (напр. utun4)"), text: $manualInterface).textFieldStyle(.roundedBorder)
                HStack {
                    Spacer()
                    Button(l10n.t("Cancel", ru: "Отмена")) { showManualSheet = false }
                    Button(l10n.t("Add", ru: "Добавить")) {
                        let id = "manual-\(manualName.lowercased().replacingOccurrences(of: " ", with: "-"))"
                        let live = state.interfaces.first(where: { $0.name == manualInterface })
                        let manual = VPNProviderInfo(
                            id: id,
                            name: manualName.isEmpty ? "Custom VPN" : manualName,
                            isInstalled: true,
                            interfaceName: manualInterface,
                            interfaceIndex: live?.index,
                            tunnelMode: .utun,
                            vpnProtocol: "Manual Tunnel",
                            isManual: true,
                            epoch: live?.epoch
                        )
                        var cfg = state.configuration
                        cfg.manualVPNProviders.append(manual)
                        Task {
                            await state.persistConfiguration(cfg)
                            showManualSheet = false
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(20)
            .frame(width: 380)
        }
    }
}

public struct InterfacesView: View {
    @Bindable var state: NetGuardAppState

    public var body: some View {
        let l10n = state.l10n
        List(state.interfaces) { iface in
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(iface.name).font(.system(.body, design: .monospaced).weight(.semibold))
                        Text(iface.type.rawValue.uppercased())
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(.quaternary, in: Capsule())
                        if iface.isActive {
                            StatusPill(title: "UP", icon: "checkmark.circle.fill", color: .green)
                        } else {
                            StatusPill(title: "DOWN", icon: "minus.circle", color: .secondary)
                        }
                    }
                    Text("Index: \(iface.index) • MTU: \(iface.mtu) • IPv4: \(iface.ipv4Addresses.joined(separator: ", ").isEmpty ? "—" : iface.ipv4Addresses.joined(separator: ", "))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if !iface.ipv6Addresses.isEmpty {
                        Text("IPv6: \(iface.ipv6Addresses.prefix(2).joined(separator: ", "))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Text(iface.epoch.epochToken)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(maxWidth: 180, alignment: .trailing)
            }
            .padding(.vertical, 3)
        }
        .navigationTitle(l10n.t("Network Interfaces", ru: "Сетевые интерфейсы"))
    }
}

public struct ProxiesView: View {
    @Bindable var state: NetGuardAppState
    @State private var showAdd = false
    @State private var name = "US SOCKS5"
    @State private var proto: ProxyProtocol = .socks5
    @State private var host = "127.0.0.1"
    @State private var portText = "1080"
    @State private var username = ""
    @State private var password = ""
    @State private var baseVPNID = ""

    public var body: some View {
        let l10n = state.l10n
        List {
            if state.configuration.proxies.isEmpty {
                ContentUnavailableView(
                    l10n.t("No Proxies Configured", ru: "Прокси не настроены"),
                    systemImage: "arrow.triangle.branch",
                    description: Text(l10n.t("Add SOCKS5 or HTTP CONNECT proxies. Passwords are stored exclusively in macOS Keychain.", ru: "Добавьте SOCKS5 или HTTP CONNECT прокси. Пароли хранятся исключительно в macOS Keychain."))
                )
            } else {
                ForEach(state.configuration.proxies) { proxy in
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(proxy.name).font(.body.weight(.medium))
                            Text("\(proxy.type.rawValue.uppercased()) • \(proxy.host):\(proxy.port) • Base VPN: \(proxy.requiredBaseVPNProviderID ?? "None")")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if let health = proxy.lastHealth {
                                Text(health.isReachable
                                     ? "Reachable (\(Int(health.latencyMs ?? 0)) ms)"
                                     : "Unreachable: \(health.errorMessage ?? "error")")
                                    .font(.caption2)
                                    .foregroundStyle(health.isReachable ? .green : .red)
                            }
                        }
                        Spacer()
                        Button(l10n.t("Check", ru: "Проверить")) {
                            Task { await state.testProxy(proxy) }
                        }
                        Button(role: .destructive) {
                            Task { await state.deleteProxy(proxy) }
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .navigationTitle(l10n.t("Proxies", ru: "Прокси"))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showAdd = true
                } label: {
                    Label(l10n.t("Add Proxy", ru: "Добавить прокси"), systemImage: "plus")
                }
            }
        }
        .sheet(isPresented: $showAdd) {
            VStack(alignment: .leading, spacing: 10) {
                Text(l10n.t("Add Proxy Server", ru: "Добавить прокси-сервер")).font(.headline)
                TextField(l10n.t("Name", ru: "Название"), text: $name).textFieldStyle(.roundedBorder)
                Picker(l10n.t("Protocol", ru: "Протокол"), selection: $proto) {
                    Text("SOCKS5").tag(ProxyProtocol.socks5)
                    Text("HTTP CONNECT").tag(ProxyProtocol.httpConnect)
                }
                HStack {
                    TextField("Host", text: $host).textFieldStyle(.roundedBorder)
                    TextField("Port", text: $portText).textFieldStyle(.roundedBorder).frame(width: 90)
                }
                TextField(l10n.t("Username (optional)", ru: "Логин (опционально)"), text: $username).textFieldStyle(.roundedBorder)
                SecureField(l10n.t("Password (stored in Keychain)", ru: "Пароль (хранится в Keychain)"), text: $password).textFieldStyle(.roundedBorder)
                Picker(l10n.t("Required Base VPN", ru: "Обязательный базовый VPN"), selection: $baseVPNID) {
                    Text(l10n.t("None (Proxy Only)", ru: "Нет (Только прокси)")).tag("")
                    ForEach(state.vpnProviders) { vpn in
                        Text(vpn.name).tag(vpn.id)
                    }
                }
                HStack {
                    Spacer()
                    Button(l10n.t("Cancel", ru: "Отмена")) { showAdd = false }
                    Button(l10n.t("Save", ru: "Сохранить")) {
                        let proxy = ProxyConfig(
                            name: name,
                            type: proto,
                            host: host,
                            port: UInt16(portText) ?? 1080,
                            username: username.isEmpty ? nil : username,
                            requiresAuthentication: !password.isEmpty,
                            requiredBaseVPNProviderID: baseVPNID.isEmpty ? nil : baseVPNID
                        )
                        Task {
                            await state.saveProxy(proxy, password: password.isEmpty ? nil : password)
                            password = ""
                            showAdd = false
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

public struct DNSView: View {
    @Bindable var state: NetGuardAppState

    public var body: some View {
        let l10n = state.l10n
        Form {
            Section(l10n.t("DNS Routing Policy", ru: "Политика маршрутизации DNS")) {
                Picker(l10n.t("DNS Mode", ru: "Режим DNS"), selection: Binding(
                    get: { state.configuration.dnsConfiguration.mode },
                    set: { newMode in
                        var cfg = state.configuration
                        cfg.dnsConfiguration.mode = newMode
                        Task { await state.persistConfiguration(cfg) }
                    }
                )) {
                    Text("Follow Route VPN").tag(DNSPolicyMode.followRouteVPN)
                    Text("Remote Proxy DNS (SOCKS5)").tag(DNSPolicyMode.remoteProxyDNS)
                    Text("Custom Secure DNS").tag(DNSPolicyMode.customSecureDNS)
                    Text("Block All Direct DNS").tag(DNSPolicyMode.blockAllDirectDNS)
                    Text("System Default").tag(DNSPolicyMode.systemDefault)
                }

                Toggle(l10n.t("Block Direct Port 53 DNS", ru: "Блокировать прямой DNS (порт 53)"), isOn: Binding(
                    get: { state.configuration.dnsConfiguration.blockDirectPort53 },
                    set: { v in
                        var cfg = state.configuration
                        cfg.dnsConfiguration.blockDirectPort53 = v
                        Task { await state.persistConfiguration(cfg) }
                    }
                ))

                Toggle(l10n.t("Block Unauthorized DNS-over-HTTPS (DoH)", ru: "Блокировать неавторизованный DoH"), isOn: Binding(
                    get: { state.configuration.dnsConfiguration.blockUnauthorizedDoH },
                    set: { v in
                        var cfg = state.configuration
                        cfg.dnsConfiguration.blockUnauthorizedDoH = v
                        Task { await state.persistConfiguration(cfg) }
                    }
                ))

                Toggle(l10n.t("Block Unauthorized DNS-over-TLS (DoT)", ru: "Блокировать неавторизованный DoT"), isOn: Binding(
                    get: { state.configuration.dnsConfiguration.blockUnauthorizedDoT },
                    set: { v in
                        var cfg = state.configuration
                        cfg.dnsConfiguration.blockUnauthorizedDoT = v
                        Task { await state.persistConfiguration(cfg) }
                    }
                ))

                Toggle(l10n.t("Enforce IPv6 Leak Protection", ru: "Защита от IPv6-утечек"), isOn: Binding(
                    get: { state.configuration.dnsConfiguration.enforceIPv6Protection },
                    set: { v in
                        var cfg = state.configuration
                        cfg.dnsConfiguration.enforceIPv6Protection = v
                        Task { await state.persistConfiguration(cfg) }
                    }
                ))
            }

            Section(l10n.t("Platform Limitation Note", ru: "Ограничение платформы macOS")) {
                Text(l10n.t(
                    "System-wide DNS queries executed by macOS's shared mDNSResponder daemon cannot always be attributed to an individual process. Enable NetGuard DNS Proxy or Remote SOCKS5 DNS for strict protection.",
                    ru: "Системные DNS-запросы, выполняемые общей службой mDNSResponder в macOS, не всегда можно точно сопоставить с конкретным процессом. Для строгой защиты используйте NetGuard DNS Proxy или удалённый DNS через SOCKS5."
                ))
                .font(.callout)
                .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("DNS")
    }
}
