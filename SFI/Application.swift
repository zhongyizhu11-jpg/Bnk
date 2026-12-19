import ApplicationLibrary
import Foundation
import Library
import Perception
import SwiftUI

@main
struct Application: App {
    @UIApplicationDelegateAdaptor private var appDelegate: ApplicationDelegate

    var body: some Scene {
        WindowGroup {
            if let message = FilePath.iOSStartupSigningError {
                VStack(alignment: .leading, spacing: 12) {
                    Text("签名配置未就绪").font(.headline)
                    Text(message)
                }
                .padding()
                .accessibilityIdentifier("startupSigningError")
            } else {
                ApplicationContent()
            }
        }
    }
}

private struct ApplicationContent: View {
    @StateModel private var environments = ExtensionEnvironments()
    @StateModel private var peerStore = TailscaleSSHPeerStore()
    @StateModel private var tailscaleViewModel = TailscaleStatusViewModel()
    @StateModel private var taildropSendManager = TaildropSendManager()
    @StateModel private var taildropInbox = TaildropInboxViewModel()

    var body: some View {
        MainView()
            .tailscaleStatusSubscription(tailscaleViewModel, environments: environments, peerStore: peerStore)
            .environmentModel(environments)
            .environmentModel(peerStore)
            .environmentModel(tailscaleViewModel)
            .environmentModel(taildropSendManager)
            .environmentModel(taildropInbox)
            .task { @MainActor in
                await ImportedFontStore.shared.bootstrap()
            }
    }
}
