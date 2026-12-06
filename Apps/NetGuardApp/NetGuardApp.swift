import SwiftUI
import NetGuardCore

@main
struct NetGuardApplication: App {
    @State private var appState = NetGuardAppState()

    var body: some Scene {
        WindowGroup("NetGuard", id: "main-dashboard") {
            MainWindowView(state: appState)
                .frame(minWidth: 920, minHeight: 620)
                .task {
                    await appState.start()
                }
        }
        .windowStyle(.titleBar)
        .defaultSize(width: 1080, height: 700)

        MenuBarExtra("NetGuard", systemImage: appState.protectionStatus.symbolName) {
            MenuBarContentView(state: appState)
        }
        .menuBarExtraStyle(.window)
    }
}
