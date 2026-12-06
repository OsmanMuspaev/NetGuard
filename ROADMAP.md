# NetGuard Roadmap

## v0.1.0 — Foundation
- Git repository, branching workflow, modular Swift Package structure, and XcodeGen project definition.
- Core models, typed errors, configuration schema, and threat model.
- Native SwiftUI shell, Menu Bar item, EN/RU localization, and CI pipeline.

## v0.2.0 — Network Discovery
- Event-driven `InterfaceManager` (`NWPathMonitor` + `SCDynamicStore` + `getifaddrs`) with route-epoch fingerprinting.
- `ProcessIdentity` using `SecCode`, `audit_token_t`, Team ID, Bundle ID, and parent ancestry.
- Extensible `VPNDiscovery` with `AmneziaAdapter`, `HappAdapter`, `WireGuardAdapter`, `OpenVPNAdapter`, `GenericTunnelAdapter`, and `ManualProviderAdapter`.

## v0.3.0 — Policy Engine
- All 10 routing policy types (`Direct`, `Block`, `Any Trusted VPN`, `Specific VPN`, `VPN Group`, `Priority Routing`, `Specific Interface`, `Proxy Only`, `VPN + Proxy`, `Custom Route`).
- Deterministic conflict resolution via route-set intersection and deny-overrides-allow precedence.
- Atomic versioned `SecureStorage` with SHA-256 integrity checks, migrations, and Keychain credential storage.

## v0.4.0 — Network Enforcement
- Unified System Extension (`NETransparentProxyProvider`, `NEFilterDataProvider`, `NEDNSProxyProvider`).
- Fail-closed flow handling (`handleNewFlow` claims and rejects blocked flows without OS fallback).
- Interface-bound outbound sockets (`IP_BOUND_IF` / `IPV6_BOUND_IF`) and active flow teardown on route invalidation.

## v0.5.0 — Proxy Engine
- Native async SOCKS5 (RFC 1928/1929, remote DNS) and HTTP CONNECT transport.
- Strict `VPN -> Proxy -> Internet` chaining bound to verified VPN interfaces.
- Policy-aware proxy health checks without direct leaks.

## v0.6.0 — DNS & Domain Protection
- `DNSProtection` engine with VPN-bound DNS, remote SOCKS5 DNS, IPv6 leak blocking, and DoH/DoT awareness.
- `DomainRules` with exact, subdomain, wildcard, IP, CIDR, port, protocol rules, and editable AI service packs.

## v0.7.0 — Browser Isolation
- `BrowserIsolation` manager with dedicated `--user-data-dir` profiles, WebRTC/QUIC hardening flags, controlled launcher, shortcut creation, and honest isolation verification.

## v0.8.0 — Monitoring, UI & Onboarding
- Full 12-section SwiftUI dashboard, real-time connection & security event feeds, diagnostics suite, Menu Bar popover, and 12-step onboarding flow.

## v0.9.0 — Security Hardening
- Automated Security & Leak Test Suite covering all 36 threat scenarios and readiness criteria.
- Performance benchmarks and repository hygiene audit.

## v1.0.0 — Stable Release
- Developer ID signing, notarization, DMG packaging, and verified live System Extension integration tests on target macOS hardware.
