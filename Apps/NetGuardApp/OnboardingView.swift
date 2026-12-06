import SwiftUI
import NetGuardCore

public struct OnboardingView: View {
    @Bindable var state: NetGuardAppState
    @Environment(\.dismiss) private var dismiss
    @State private var step = 0

    public var body: some View {
        let l10n = state.l10n
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.largeTitle)
                    .foregroundStyle(.blue)
                VStack(alignment: .leading) {
                    Text(l10n.t("NetGuard Setup", ru: "Настройка NetGuard"))
                        .font(.title2.weight(.semibold))
                    Text(l10n.t("Step \(step + 1) of 5", ru: "Шаг \(step + 1) из 5"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            Divider()

            Group {
                switch step {
                case 0:
                    VStack(alignment: .leading, spacing: 10) {
                        Text(l10n.t("Fail-Closed Network Protection", ru: "Принцип Fail-Closed"))
                            .font(.headline)
                        Text(l10n.t(
                            "NetGuard ensures protected apps, AI tools, and isolated browsers never leak traffic over your real public IP when a required VPN or proxy disconnects.",
                            ru: "NetGuard гарантирует, что защищённые приложения, AI-инструменты и изолированные браузеры не отправят трафик через ваш реальный IP при отключении VPN или прокси."
                        ))
                        Text(l10n.t(
                            "NetGuard uses official macOS Network Extensions and never requires disabling SIP or Gatekeeper.",
                            ru: "NetGuard использует официальные macOS Network Extensions и не требует отключения SIP или Gatekeeper."
                        ))
                        .foregroundStyle(.secondary)
                    }
                case 1:
                    VStack(alignment: .leading, spacing: 10) {
                        Text(l10n.t("System Extension Activation", ru: "Активация системного расширения"))
                            .font(.headline)
                        Text(state.extensionHealth.statusDetail)
                            .foregroundStyle(state.extensionHealth.isFullyOperational ? .green : .orange)
                        Button(l10n.t("Request System Extension Activation", ru: "Запросить активацию расширения")) {
                            state.extensionCoordinator.activateSystemExtension()
                        }
                        .buttonStyle(.borderedProminent)
                        Text(l10n.t(
                            "Approve NetGuard in System Settings > General > Login Items & Extensions > Network Extensions. Note: Activation requires an Apple Developer Program signed build.",
                            ru: "Подтвердите NetGuard в Системных настройках > Основные > Объекты входа и расширения > Сетевые расширения. Примечание: активация требует подписи Apple Developer Program."
                        ))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                case 2:
                    VStack(alignment: .leading, spacing: 10) {
                        Text(l10n.t("Select Trusted VPN Providers", ru: "Выберите доверенные VPN-провайдеры"))
                            .font(.headline)
                        if state.vpnProviders.isEmpty {
                            Text(l10n.t("No VPN clients currently detected. You can add them anytime in VPN Providers.", ru: "VPN-клиенты не обнаружены. Вы сможете добавить их позже в разделе VPN-провайдеры."))
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(state.vpnProviders) { vpn in
                                Toggle(isOn: Binding(
                                    get: { state.configuration.trustedVPNProviderIDs.contains(vpn.id) },
                                    set: { _ in Task { await state.toggleTrustedVPN(providerID: vpn.id) } }
                                )) {
                                    Text("\(vpn.name) (\(vpn.verificationStatus.rawValue))")
                                }
                            }
                        }
                    }
                case 3:
                    VStack(alignment: .leading, spacing: 10) {
                        Text(l10n.t("Built-in AI Service Domain Packs", ru: "Встроенные правила AI-сервисов"))
                            .font(.headline)
                        ForEach(state.configuration.domainRuleGroups) { group in
                            Label("\(group.name) (\(group.rules.count) rules)", systemImage: group.isEnabled ? "checkmark.circle.fill" : "circle")
                        }
                    }
                default:
                    VStack(alignment: .leading, spacing: 10) {
                        Text(l10n.t("Actual Protection Status", ru: "Фактический статус защиты"))
                            .font(.headline)
                        StatusPill(
                            title: state.protectionStatus.localizedTitle(l10n),
                            icon: state.protectionStatus.symbolName,
                            color: state.protectionStatus.color
                        )
                        if !state.extensionHealth.isFullyOperational {
                            Text(l10n.t(
                                "System Extension is not yet active. You can configure policies now, and enforcement will begin once the signed extension is approved in System Settings.",
                                ru: "Системное расширение ещё не активно. Вы можете настроить политики сейчас; принудительная фильтрация начнётся после активации подписанного расширения в Системных настройках."
                            ))
                            .font(.callout)
                            .foregroundStyle(.orange)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, minHeight: 170, alignment: .topLeading)

            Divider()

            HStack {
                if step > 0 {
                    Button(l10n.t("Back", ru: "Назад")) { step -= 1 }
                }
                Spacer()
                if step < 4 {
                    Button(l10n.t("Continue", ru: "Далее")) { step += 1 }
                        .buttonStyle(.borderedProminent)
                } else {
                    Button(l10n.t("Finish", ru: "Завершить")) {
                        var cfg = state.configuration
                        cfg.preferences.hasCompletedOnboarding = true
                        Task {
                            await state.persistConfiguration(cfg)
                            dismiss()
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(24)
        .frame(width: 520)
    }
}
