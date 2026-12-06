# Security Policy

## Core Security Principle: Fail-Closed

NetGuard is designed around a strict **Fail-Closed** model: protected applications, browser profiles, and domain rules must never silently fall back to a direct physical network interface when their required VPN, interface, or proxy route is unavailable, unverified, or stale.

## Reporting a Vulnerability

If you discover a security vulnerability, route leak, policy bypass, or credential handling issue in NetGuard:

1. **Do not** open a public GitHub issue with exploit details.
2. Report the issue privately via GitHub Security Advisories or direct maintainer contact.
3. Include:
   - macOS version and CPU architecture (`arm64` / `x86_64`)
   - NetGuard version and active system extension status
   - Steps to reproduce, expected policy behavior, and observed behavior
   - Sanitized diagnostic output (never include proxy passwords, tokens, or personal IPs)

## Scope & Known Platform Boundaries

- NetGuard relies on Apple's public `NetworkExtension`, `SystemExtensions`, and `Security` frameworks. It does not require disabling SIP or Gatekeeper and does not use kernel extensions or private APIs.
- Activating macOS System Extensions requires valid Apple Developer Program signing and explicit user approval in **System Settings > Login Items & Extensions**.
- System-wide DNS queries executed by shared macOS daemons (e.g., `mDNSResponder`) cannot always be attributed to an individual originating process without strict DNS proxy enforcement. See `Documentation/en/limitations.md` for details.
- Standard SOCKS5 does not encrypt traffic between the local client and the proxy server unless tunneled through a VPN (`VPN + Proxy` policy).
