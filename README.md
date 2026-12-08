**English** · [Русский](README.ru.md)

# NetGuard

Per-application fail-closed network policy manager for macOS built with **Swift**, **SwiftUI**, and **Network Extension**.

> **Status: pre-release (`0.x`).** Core policy engine, interface discovery, proxy (HTTP CONNECT / SOCKS5), DNS, and storage modules are implemented and covered by unit & integration tests. System-level enforcement via Network Extension is implemented but not yet verified end-to-end; see [limitations](Documentation/en/limitations.md).

## Key Features

- **Fail-Closed Policy Engine:** per-app and per-domain routing (`Direct`, `Block`, `Specific VPN`, `Any Trusted VPN`, `Proxy`, `VPN + Proxy`) with zero silent fallback to direct traffic.
- **Leak & Interface Protection:** IPv6 leak blocking for protected apps, interface epoch validation on `utun` reuse, and child-process policy inheritance.
- **Proxy Engine:** HTTP CONNECT (Basic auth) and SOCKS5 (remote DNS) with strict fail-closed error handling.
- **Native macOS UI:** SwiftUI dashboard, menu bar control, onboarding, and instant EN/RU language switcher.
- **Sanitized Diagnostics:** diagnostic report generation without leaking credentials or tokens.

## Documentation

- [Architecture (EN)](Documentation/en/architecture.md) · [Архитектура (RU)](Documentation/ru/architecture.md)
- [Limitations (EN)](Documentation/en/limitations.md) · [Ограничения (RU)](Documentation/ru/limitations.md)
- [Security Policy](SECURITY.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md)

## Build & Test

Requires **macOS 15+** and **Xcode 16+**.

```bash
brew install xcodegen
./Scripts/test.sh
./Scripts/build.sh
```

Running the system extension requires an Apple Developer Program team (see `Configs/Signing.xcconfig.template`).

## License

[MIT](LICENSE)
