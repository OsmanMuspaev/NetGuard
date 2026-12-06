// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NetGuardKit",
    defaultLocalization: "en",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "NetGuardCore", targets: ["NetGuardCore"]),
        .library(name: "InterfaceManager", targets: ["InterfaceManager"]),
        .library(name: "ProcessIdentity", targets: ["ProcessIdentity"]),
        .library(name: "VPNDiscovery", targets: ["VPNDiscovery"]),
        .library(name: "PolicyEngine", targets: ["PolicyEngine"]),
        .library(name: "SecureStorage", targets: ["SecureStorage"]),
        .library(name: "ProxyEngine", targets: ["ProxyEngine"]),
        .library(name: "DNSProtection", targets: ["DNSProtection"]),
        .library(name: "RouteEngine", targets: ["RouteEngine"]),
        .library(name: "BrowserIsolation", targets: ["BrowserIsolation"]),
        .library(name: "Diagnostics", targets: ["Diagnostics"])
    ],
    targets: [
        .target(
            name: "NetGuardCore",
            dependencies: [],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "InterfaceManager",
            dependencies: ["NetGuardCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "ProcessIdentity",
            dependencies: ["NetGuardCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "VPNDiscovery",
            dependencies: ["NetGuardCore", "InterfaceManager", "ProcessIdentity"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "PolicyEngine",
            dependencies: ["NetGuardCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "SecureStorage",
            dependencies: ["NetGuardCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "ProxyEngine",
            dependencies: ["NetGuardCore", "SecureStorage"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "DNSProtection",
            dependencies: ["NetGuardCore", "InterfaceManager", "ProxyEngine"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "RouteEngine",
            dependencies: [
                "NetGuardCore",
                "InterfaceManager",
                "ProcessIdentity",
                "VPNDiscovery",
                "PolicyEngine",
                "ProxyEngine",
                "DNSProtection",
                "SecureStorage"
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "BrowserIsolation",
            dependencies: ["NetGuardCore", "ProcessIdentity", "RouteEngine"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "Diagnostics",
            dependencies: [
                "NetGuardCore",
                "InterfaceManager",
                "VPNDiscovery",
                "PolicyEngine",
                "ProxyEngine",
                "DNSProtection",
                "BrowserIsolation",
                "RouteEngine"
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "NetGuardUnitTests",
            dependencies: [
                "NetGuardCore",
                "InterfaceManager",
                "ProcessIdentity",
                "VPNDiscovery",
                "PolicyEngine",
                "SecureStorage",
                "ProxyEngine",
                "DNSProtection",
                "RouteEngine",
                "BrowserIsolation",
                "Diagnostics"
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "NetGuardSecurityTests",
            dependencies: [
                "NetGuardCore",
                "InterfaceManager",
                "ProcessIdentity",
                "VPNDiscovery",
                "PolicyEngine",
                "SecureStorage",
                "ProxyEngine",
                "DNSProtection",
                "RouteEngine",
                "BrowserIsolation",
                "Diagnostics"
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "NetGuardIntegrationTests",
            dependencies: [
                "NetGuardCore",
                "InterfaceManager",
                "ProcessIdentity",
                "VPNDiscovery",
                "PolicyEngine",
                "SecureStorage",
                "ProxyEngine",
                "DNSProtection",
                "RouteEngine",
                "BrowserIsolation",
                "Diagnostics"
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        )
    ]
)
