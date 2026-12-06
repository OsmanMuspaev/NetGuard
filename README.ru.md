[English](README.md) | Русский

# NetGuard

Менеджер сетевых политик для macOS с принципом fail-closed (Swift, SwiftUI, Network Extension).

**Статус: пре-релиз (0.x).** Модули политик, обнаружения VPN, прокси, DNS и хранения покрыты тестами. Системное принуждение реализовано, но не проверено end-to-end; см. [ограничения](Documentation/ru/limitations.md).

## Сборка
```
brew install xcodegen
./Scripts/test.sh
./Scripts/build.sh
```
Нужны macOS 15+, Xcode 16+. Для запуска системного расширения нужна команда Apple Developer Program.

## Лицензия
MIT
