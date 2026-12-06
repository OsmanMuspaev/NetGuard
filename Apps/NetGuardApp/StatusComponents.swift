import SwiftUI
import NetGuardCore

public struct StatusPill: View {
    public let title: String
    public let icon: String
    public let color: Color

    public init(title: String, icon: String, color: Color) {
        self.title = title
        self.icon = icon
        self.color = color
    }

    public var body: some View {
        Label(title, systemImage: icon)
            .font(.caption.weight(.medium))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .foregroundStyle(color)
            .background(color.opacity(0.14), in: Capsule())
            .accessibilityLabel(title)
    }
}

public extension ProtectionStatus {
    var color: Color {
        switch self {
        case .protected: return .green
        case .partialProtection, .unverified: return .orange
        case .blocked, .error: return .red
        case .disabled: return .secondary
        }
    }

    var symbolName: String {
        switch self {
        case .protected: return "checkmark.shield.fill"
        case .partialProtection: return "exclamationmark.shield.fill"
        case .blocked: return "xmark.shield.fill"
        case .unverified: return "questionmark.diamond.fill"
        case .error: return "exclamationmark.octagon.fill"
        case .disabled: return "shield.slash"
        }
    }

    func localizedTitle(_ l10n: L10n) -> String {
        switch self {
        case .protected: return l10n.t("Protected", ru: "Защищено")
        case .partialProtection: return l10n.t("Partial Protection", ru: "Частичная защита")
        case .blocked: return l10n.t("Blocked (Fail-Closed)", ru: "Заблокировано (Fail-Closed)")
        case .unverified: return l10n.t("Unverified", ru: "Не подтверждено")
        case .error: return l10n.t("Error", ru: "Ошибка")
        case .disabled: return l10n.t("Disabled", ru: "Отключено")
        }
    }
}

public extension VPNVerificationStatus {
    var color: Color {
        switch self {
        case .verified: return .green
        case .unverified, .ambiguous: return .orange
        case .error: return .red
        case .disconnected, .unsupported: return .secondary
        }
    }

    var symbolName: String {
        switch self {
        case .verified: return "checkmark.seal.fill"
        case .unverified: return "exclamationmark.triangle.fill"
        case .ambiguous: return "exclamationmark.2"
        case .disconnected: return "minus.circle"
        case .unsupported: return "nosign"
        case .error: return "xmark.octagon.fill"
        }
    }
}

public struct MetricTile: View {
    public let title: String
    public let value: String
    public let icon: String
    public let accent: Color

    public init(title: String, value: String, icon: String, accent: Color = .blue) {
        self.title = title
        self.value = value
        self.icon = icon
        self.accent = accent
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Image(systemName: icon)
                    .foregroundStyle(accent)
                Spacer()
            }
            Text(value)
                .font(.title2.weight(.semibold))
                .monospacedDigit()
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

public struct RoutingPolicyPicker: View {
    @Binding public var policy: RoutingPolicy
    public let vpnProviders: [VPNProviderInfo]
    public let proxies: [ProxyConfig]
    public let l10n: L10n

    public var body: some View {
        Menu {
            Button(l10n.t("Direct", ru: "Прямое подключение")) { policy = .direct }
            Button(l10n.t("Block", ru: "Блокировать")) { policy = .block }
            Button(l10n.t("Any Trusted VPN", ru: "Любой доверенный VPN")) { policy = .anyTrustedVPN }

            if !vpnProviders.isEmpty {
                Divider()
                Menu(l10n.t("Specific VPN", ru: "Конкретный VPN")) {
                    ForEach(vpnProviders) { vpn in
                        Button(vpn.name) { policy = .specificVPN(providerID: vpn.id) }
                    }
                }
            }

            if !proxies.isEmpty {
                Divider()
                Menu(l10n.t("Proxy Only", ru: "Только прокси")) {
                    ForEach(proxies) { proxy in
                        Button(proxy.name) { policy = .proxyOnly(proxyID: proxy.id) }
                    }
                }
                Menu(l10n.t("VPN + Proxy", ru: "VPN + Прокси")) {
                    ForEach(proxies) { proxy in
                        Button("\(l10n.t("Any Trusted VPN", ru: "Любой VPN")) + \(proxy.name)") {
                            policy = .vpnPlusProxy(vpnProviderID: nil, proxyID: proxy.id)
                        }
                        ForEach(vpnProviders) { vpn in
                            Button("\(vpn.name) + \(proxy.name)") {
                                policy = .vpnPlusProxy(vpnProviderID: vpn.id, proxyID: proxy.id)
                            }
                        }
                    }
                }
            }
        } label: {
            Text(policy.displayName)
                .frame(minWidth: 130, alignment: .leading)
        }
    }
}
