import ApplicationLibrary
import Foundation
import Library
import Perception
import SwiftUI

/// Check the installed bundle before touching Library's shared paths.
enum StartupSigningCheck {
    static let errorMessage: String? = {
        guard let packageName = Bundle.main.object(forInfoDictionaryKey: "BasePackageIdentifier") as? String,
              !packageName.isEmpty,
              let group = Bundle.main.object(forInfoDictionaryKey: "AppGroupIdentifier") as? String,
              !group.isEmpty
        else {
            return "安装包缺少应用标识或 App Group 配置。请从官方构建重新签名。"
        }
        guard FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) != nil else {
            return "无法访问 App Group 共享容器。请用有对应 App Group 权限的描述文件重新签名，包括主应用和 Packet Tunnel 扩展。"
        }
        return nil
    }()
}

@main
struct Application: App {
    @UIApplicationDelegateAdaptor private var appDelegate: ApplicationDelegate

    var body: some Scene {
        WindowGroup {
            if let message = StartupSigningCheck.errorMessage {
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
