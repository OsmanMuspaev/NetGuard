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
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .foregroundStyle(color)
            .background(color.opacity(0.13), in: Capsule())
            .overlay(Capsule().strokeBorder(color.opacity(0.28), lineWidth: 0.75))
            .contentTransition(.symbolEffect(.replace))
            .animation(.snappy(duration: 0.25), value: title)
            .accessibilityLabel(title)
    }
}

public struct ProtectionShieldBadge: View {
    public let status: ProtectionStatus

    public init(status: ProtectionStatus) {
        self.status = status
    }

    public var body: some View {
        ZStack {
            Circle()
                .fill(status.color.opacity(0.14))
                .frame(width: 54, height: 54)
            Circle()
                .strokeBorder(status.color.opacity(0.32), lineWidth: 1)
                .frame(width: 54, height: 54)
            Image(systemName: status.symbolName)
                .font(.system(size: 26, weight: .semibold))
                .foregroundStyle(status.color)
                .contentTransition(.symbolEffect(.replace))
                .symbolEffect(.pulse.byLayer, options: .repeating.speed(0.5), isActive: status == .protected)
        }
        .animation(.spring(response: 0.38, dampingFraction: 0.8), value: status)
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
    public var action: (() -> Void)?

    @State private var isHovered = false

    public init(
        title: String,
        value: String,
        icon: String,
        accent: Color = .blue,
        action: (() -> Void)? = nil
    ) {
        self.title = title
        self.value = value
        self.icon = icon
        self.accent = accent
        self.action = action
    }

    public var body: some View {
        let content = VStack(alignment: .leading, spacing: 8) {
            HStack {
                ZStack {
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(accent.opacity(0.14))
                        .frame(width: 28, height: 28)
                    Image(systemName: icon)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(accent)
                }
                Spacer()
                if action != nil {
                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .opacity(isHovered ? 1 : 0.45)
                }
            }
            Text(value)
                .font(.title2.weight(.semibold))
                .monospacedDigit()
                .contentTransition(.numericText())
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(
                    isHovered ? accent.opacity(0.35) : Color.primary.opacity(0.08),
                    lineWidth: 1
                )
        )
        .scaleEffect(isHovered && action != nil ? 1.015 : 1.0)
        .animation(.snappy(duration: 0.2), value: isHovered)
        .animation(.snappy(duration: 0.25), value: value)
        .onHover { hovering in
            isHovered = hovering
        }

        if let action {
            Button(action: action) {
                content
            }
            .buttonStyle(.plain)
        } else {
            content
        }
    }
}

public struct RoutingPolicyPicker: View {
    @Binding public var policy: RoutingPolicy
    public let vpnProviders: [VPNProviderInfo]
    public let proxies: [ProxyConfig]
    public let l10n: L10n

    public var body: some View {
        Menu {
            Button {
                policy = .direct
            } label: {
                Label(l10n.t("Direct", ru: "Прямое подключение"), systemImage: "network")
            }
            Button {
                policy = .block
            } label: {
                Label(l10n.t("Block", ru: "Блокировать"), systemImage: "xmark.shield")
            }
            Button {
                policy = .anyTrustedVPN
            } label: {
                Label(l10n.t("Any Trusted VPN", ru: "Любой доверенный VPN"), systemImage: "lock.shield")
            }

            if !vpnProviders.isEmpty {
                Divider()
                Menu {
                    ForEach(vpnProviders) { vpn in
                        Button(vpn.name) { policy = .specificVPN(providerID: vpn.id) }
                    }
                } label: {
                    Label(l10n.t("Specific VPN", ru: "Конкретный VPN"), systemImage: "shield.lefthalf.filled")
                }
            }

            if !proxies.isEmpty {
                Divider()
                Menu {
                    ForEach(proxies) { proxy in
                        Button(proxy.name) { policy = .proxyOnly(proxyID: proxy.id) }
                    }
                } label: {
                    Label(l10n.t("Proxy Only", ru: "Только прокси"), systemImage: "arrow.triangle.branch")
                }
                Menu {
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
                } label: {
                    Label(l10n.t("VPN + Proxy", ru: "VPN + Прокси"), systemImage: "point.3.connected.trianglepath.dotted")
                }
            }
        } label: {
            Text(policy.displayName)
                .frame(minWidth: 130, alignment: .leading)
        }
    }
}
