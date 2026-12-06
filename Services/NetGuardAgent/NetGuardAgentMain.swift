import Foundation
import OSLog
import NetGuardCore
import RouteEngine

/// Independent background helper agent (SMAppService).
/// Maintains network interface/epoch monitoring and policy sync even when the SwiftUI GUI is closed.
@main
struct NetGuardAgentMain {
    static func main() async {
        let logger = Logger(subsystem: "com.netguard.macos.agent", category: "Lifecycle")
        logger.notice("NetGuard background agent starting")

        let engine = RouteEngine()
        await engine.bootstrap()

        // Keep agent alive cleanly on cooperative runtime without busy polling
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(30))
            _ = await engine.vpnDiscovery.discoverProviders()
        }
    }
}
