# Архитектура NetGuard

## Обзор

NetGuard разделяет платформонезависимую логику безопасности (`Packages/NetGuardKit`) и системные компоненты macOS (`Apps/NetGuardApp`, `Extensions/NetGuardExtension`, `Services/NetGuardAgent`).

```mermaid
flowchart TD
    App[NetGuardApp SwiftUI + MenuBarExtra] --> Core[NetGuardKit]
    Agent[NetGuardAgent SMAppService] --> Core
    Ext[NetGuardExtension System Extension] --> Core

    subgraph Core [Packages/NetGuardKit]
        IF[InterfaceManager + RouteEpoch]
        PID[ProcessIdentity SecCode/audit_token]
        VPN[VPNDiscovery Адаптеры]
        POL[PolicyEngine Fail-Closed]
        PRX[ProxyEngine SOCKS5/HTTP + IP_BOUND_IF]
        DNS[DNSProtection]
        STR[SecureStorage SHA-256 + Keychain]
        RT[RouteEngine Координатор]
        BR[BrowserIsolation]
        DG[Diagnostics]
    end
```

## Принцип Fail-Closed

1. **Семантика Transparent Proxy**: В `NETransparentProxyProvider` возврат `false` из `handleNewFlow(_:)` передаёт поток обратно ОС (прямой маршрут). NetGuard возвращает `false` только для явно разрешённых `.direct`-потоков; заблокированные потоки захватываются (`true`) и немедленно закрываются с `EACCES`.
2. **Жёсткая привязка к интерфейсу**: Исходящие сокеты для VPN и цепочек `VPN + Proxy` привязываются через `IP_BOUND_IF` / `IPV6_BOUND_IF` до вызова `connect()`, исключая утечку пакетов через физический интерфейс.
3. **Защита от повторного использования `utun`**: Каждое состояние интерфейса получает отпечаток `RouteEpoch` `(name, index, IPv4, IPv6, MTU, owner)`. При переподключении или переназначении `utun` другому VPN старый маршрут немедленно аннулируется.
4. **Разрешение конфликтов политик**: При совпадении правил приложения, браузерного профиля и домена вычисляется пересечение допустимых подтверждённых маршрутов. Явный запрет имеет приоритет; пустое пересечение приводит к блокировке (`Block`).
