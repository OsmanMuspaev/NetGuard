# Changelog

All notable changes to NetGuard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Modular Swift Package architecture (`NetGuardKit`) covering core models, interface discovery, process identity, VPN discovery adapters, fail-closed policy engine, secure storage, proxy transport, DNS protection, route engine, browser isolation, and diagnostics.
- Native macOS SwiftUI application (`NetGuardApp`) with `NavigationSplitView`, Menu Bar status item, EN/RU localization, Light/Dark mode support, and onboarding workflow.
- Unified macOS System Extension (`NetGuardExtension`) implementing `NETransparentProxyProvider`, `NEFilterDataProvider`, and `NEDNSProxyProvider` with fail-closed flow handling.
- Background agent (`NetGuardAgent`) for policy synchronization and lifecycle monitoring.
- Automated unit, integration, and security leak test suites.
- Bilingual English and Russian documentation (`Documentation/en/`, `Documentation/ru/`).
- Build, test, lint, diagnostics, packaging, and safe uninstall scripts.
- GitHub Actions CI workflow.
