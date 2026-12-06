# Limitations and verification status

- Verified on a development Mac: package unit/security/integration tests pass; the app, system extension and agent compile (unsigned).
- NOT verified: system extension activation, live flow interception, behaviour on extension crash, reboot and sleep/wake. These require a build signed with an Apple Developer Program team and the Network Extension entitlements, plus user approval in System Settings.
- Fail-closed in the extension relies on claiming flows and closing them; if the extension is not running, the OS routes traffic directly. This limitation is inherent to NETransparentProxyProvider.
- UDP/QUIC from protected flows is currently rejected rather than relayed.
- Ownership of third-party utun interfaces is inferred from process and service evidence; with several active tunnels the result is `ambiguous` and traffic is blocked.
- Plain SOCKS5 is unencrypted between client and proxy; use VPN + Proxy.
