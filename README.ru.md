[English](README.md) · **Русский**

# NetGuard

Менеджер сетевых политик уровня приложений (fail-closed) для macOS на **Swift**, **SwiftUI** и **Network Extension**.

> **Статус: pre-release (`0.x`).** Ядро политик, обнаружение интерфейсов, прокси-движок (HTTP CONNECT / SOCKS5), DNS и хранилище реализованы и покрыты юнит- и интеграционными тестами. Системный enforcement через Network Extension реализован, но ещё не проверен end-to-end — см. [ограничения](Documentation/ru/limitations.md).

## Основные возможности

- **Fail-Closed движок политик:** маршрутизация по приложениям и доменам (`Direct`, `Block`, `Конкретный VPN`, `Любой доверенный VPN`, `Proxy`, `VPN + Proxy`) без скрытого отката в прямой трафик.
- **Защита от утечек и переиспользования интерфейсов:** блокировка IPv6 для защищённых приложений, проверка эпохи `utun`-интерфейсов и наследование политик дочерними процессами.
- **Прокси-движок:** HTTP CONNECT (Basic auth) и SOCKS5 (удалённый DNS) со строгой обработкой ошибок.
- **Нативный интерфейс macOS:** дашборд на SwiftUI, управление из меню-бара, онбординг и мгновенное переключение языка EN/RU.
- **Безопасная диагностика:** формирование JSON-отчётов без утечки паролей и токенов.

## Документация

- [Архитектура (RU)](Documentation/ru/architecture.md) · [Architecture (EN)](Documentation/en/architecture.md)
- [Ограничения (RU)](Documentation/ru/limitations.md) · [Limitations (EN)](Documentation/en/limitations.md)
- [Политика безопасности](SECURITY.md) · [Дорожная карта](ROADMAP.md) · [История изменений](CHANGELOG.md)

## Сборка и тесты

Требуется **macOS 15+** и **Xcode 16+**.

```bash
brew install xcodegen
./Scripts/test.sh
./Scripts/build.sh
```

Для запуска системного расширения требуется аккаунт Apple Developer Program (см. `Configs/Signing.xcconfig.template`).

## Лицензия

[MIT](LICENSE)
