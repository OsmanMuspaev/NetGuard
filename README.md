English | [Русский](README.ru.md)

# NetGuard

Per-application fail-closed network policy manager for macOS (Swift, SwiftUI, Network Extension).

**Status: pre-release (0.x).** Core policy, discovery, proxy, DNS and storage modules are tested. System-level enforcement is implemented but not yet verified end to end; see [limitations](Documentation/en/limitations.md).

## Build
```
brew install xcodegen
./Scripts/test.sh
./Scripts/build.sh
```
Requires macOS 15+, Xcode 16+. Running the system extension requires an Apple Developer Program team (see Configs/Signing.xcconfig.template).

## License
MIT
