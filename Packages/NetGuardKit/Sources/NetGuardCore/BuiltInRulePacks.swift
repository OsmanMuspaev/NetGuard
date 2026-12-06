import Foundation

public enum BuiltInRulePacks {
    public static func defaultDomainGroups() -> [DomainRuleGroup] {
        [
            DomainRuleGroup(
                name: "Anthropic & Claude",
                description: "Claude Desktop, Claude Code, and Anthropic API endpoints.",
                isBuiltIn: true,
                isEnabled: true,
                policy: .anyTrustedVPN,
                rules: [
                    DomainRule(pattern: "claude.ai", matchType: .exactDomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "*.claude.ai", matchType: .wildcard, policy: .anyTrustedVPN),
                    DomainRule(pattern: "anthropic.com", matchType: .exactDomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "*.anthropic.com", matchType: .wildcard, policy: .anyTrustedVPN),
                    DomainRule(pattern: "api.anthropic.com", matchType: .exactDomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "console.anthropic.com", matchType: .exactDomain, policy: .anyTrustedVPN)
                ]
            ),
            DomainRuleGroup(
                name: "OpenAI, ChatGPT & Codex",
                description: "OpenAI API, ChatGPT web, and Codex CLI/Desktop services.",
                isBuiltIn: true,
                isEnabled: true,
                policy: .anyTrustedVPN,
                rules: [
                    DomainRule(pattern: "openai.com", matchType: .exactDomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "*.openai.com", matchType: .wildcard, policy: .anyTrustedVPN),
                    DomainRule(pattern: "chatgpt.com", matchType: .exactDomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "*.chatgpt.com", matchType: .wildcard, policy: .anyTrustedVPN),
                    DomainRule(pattern: "oaistatic.com", matchType: .subdomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "oaiusercontent.com", matchType: .subdomain, policy: .anyTrustedVPN)
                ]
            ),
            DomainRuleGroup(
                name: "Google Antigravity & Gemini",
                description: "Google Gemini API, AI Studio, and Antigravity endpoints.",
                isBuiltIn: true,
                isEnabled: true,
                policy: .anyTrustedVPN,
                rules: [
                    DomainRule(pattern: "gemini.google.com", matchType: .exactDomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "aistudio.google.com", matchType: .exactDomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "generativelanguage.googleapis.com", matchType: .exactDomain, policy: .anyTrustedVPN),
                    DomainRule(pattern: "antigravity.google", matchType: .subdomain, policy: .anyTrustedVPN)
                ]
            )
        ]
    }

    public static func defaultConfiguration() -> AppConfiguration {
        AppConfiguration(
            schemaVersion: AppConfiguration.currentSchemaVersion,
            policyVersion: 1,
            globalKillSwitchActive: false,
            applicationRules: [],
            domainRuleGroups: defaultDomainGroups(),
            vpnGroups: [],
            trustedVPNProviderIDs: [],
            manualVPNProviders: [],
            trustedInterfaceNames: [],
            proxies: [],
            browserProfiles: [],
            dnsConfiguration: DNSConfiguration(),
            preferences: UserPreferences()
        )
    }
}
