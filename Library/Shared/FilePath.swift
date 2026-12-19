import Foundation

public enum FilePath {
    public static let packageName = AppConfiguration.packageName
    public static let groupName = AppConfiguration.appGroupID

    #if os(iOS)
        private static let sharedContainer: (url: URL?, error: String?) = {
            guard let package = Bundle.main.object(forInfoDictionaryKey: "BasePackageIdentifier") as? String,
                  !package.isEmpty,
                  let group = Bundle.main.object(forInfoDictionaryKey: "AppGroupIdentifier") as? String,
                  !group.isEmpty
            else {
                return (nil, "安装包缺少应用标识或 App Group 配置。请从官方构建重新签名。")
            }
            guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
                return (nil, "无法访问 App Group 共享容器。请检查主应用和 VPN 扩展的签名描述文件。")
            }
            return (url, nil)
        }()

        public static var iOSStartupSigningError: String? { sharedContainer.error }
        public static let sharedDirectory = sharedContainer.url!
    #elseif os(tvOS)
        private static let defaultSharedDirectory: URL! = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupName)
        public static let sharedDirectory = defaultSharedDirectory
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("Caches", isDirectory: true)
    #elseif os(macOS)
        private static let defaultSharedDirectory: URL! = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupName)
        public static var sharedDirectory: URL! = defaultSharedDirectory
    #endif

    #if os(iOS)
        public static let cacheDirectory = sharedDirectory
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("Caches", isDirectory: true)
    #elseif os(tvOS)
        public static let cacheDirectory = sharedDirectory
    #elseif os(macOS)
        public static var cacheDirectory: URL {
            sharedDirectory
                .appendingPathComponent("Library", isDirectory: true)
                .appendingPathComponent("Caches", isDirectory: true)
        }
    #endif

    #if os(macOS)
        public static var workingDirectory: URL {
            cacheDirectory.appendingPathComponent("Working", isDirectory: true)
        }
    #else
        public static let workingDirectory = cacheDirectory.appendingPathComponent("Working", isDirectory: true)

    #endif

    public static var iCloudDirectory = FileManager.default.url(forUbiquityContainerIdentifier: nil)?.appendingPathComponent("Documents", isDirectory: true) ?? URL(string: "stub")!
}

public extension URL {
    var fileName: String {
        var path = relativePath
        if let index = path.lastIndex(of: "/") {
            path = String(path[path.index(index, offsetBy: 1)...])
        }
        return path
    }
}
