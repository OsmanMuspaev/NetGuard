# NetGuard Architecture

## Overview

NetGuard separates platform-independent security logic (`Packages/NetGuardKit`) from macOS integration surfaces (`Apps/NetGuardApp`, `Extensions/NetGuardExtension`, `Services/NetGuardAgent`).

```mermaid
flowchart TD
    App[NetGuardApp SwiftUI + MenuBarExtra] --> Core[NetGuardKit]
    Agent[NetGuardAgent SMAppService] --> Core
    Ext[NetGuardExtension System Extension] --> Core

    subgraph Core [Packages/NetGuardKit]
        IF[InterfaceManager + RouteEpoch]
        PID[ProcessIdentity SecCode/audit_token]
        VPN[VPNDiscovery Adapters]
        POL[PolicyEngine Fail-Closed]
        PRX[ProxyEngine SOCKS5/HTTP + IP_BOUND_IF]
        DNS[DNSProtection]
        STR[SecureStorage SHA-256 + Keychain]
        RT[RouteEngine Coordinator]
        BR[BrowserIsolation]
        DG[Diagnostics]
    end
```

## Fail-Closed Principle

1. **Transparent Proxy Semantics**: In `NETransparentProxyProvider`, returning `false` from `handleNewFlow(_:)` returns the flow to the OS (direct routing). NetGuard only returns `false` for explicitly `.direct` flows; blocked flows are claimed (`true`) and closed immediately with `EACCES`.
2. **Strict Interface Binding**: Outbound sockets for VPN and `VPN + Proxy` chains are pinned with `IP_BOUND_IF` / `IPV6_BOUND_IF` prior to `connect()`, preventing any SYN or DNS packet from leaking onto a physical interface.
3. **Dynamic `utun` Epoch Tracking**: Every interface incarnation is fingerprinted by `(name, index, IPv4, IPv6, MTU, owner)`. If a `utun` disappears or is reassigned to another VPN, stale epochs are rejected fail-closed.
4. **Policy Conflict Resolution**: Multiple matching rules (Domain, Browser Profile, Application) are resolved by intersecting their verified route sets. Explicit deny overrides allow; an empty intersection results in `Block`.
