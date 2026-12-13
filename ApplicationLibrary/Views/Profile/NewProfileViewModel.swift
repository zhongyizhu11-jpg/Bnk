import Network
import Foundation
import Libbox
import Library
import Perception
import SwiftUI

@MainActor
@Perceptible
public final class NewProfileViewModel: BaseViewModel {
    public var isSaving = false
    public var createSucceeded = false
    public var profileName = ""
    #if !os(tvOS)
        public var profileType = ProfileType.local
    #else
        public var profileType = ProfileType.remote
    #endif
    public var useLinks = false
    public var linkMode = 0
    public var nodeLinks = ""
    public var chainEnabled = false
    public var entryHost = ""
    public var entryPort = ""
    public var entrySecret = ""
    public var exitHost = ""
    public var exitPort = ""
    public var exitSecret = ""
    public var directLAN = false
    public var chainRules = ""
    public var dot = false
    public var fileImport = false
    public var fileURL: URL?
    public var remotePath = ""
    public var autoUpdate = true
    public var autoUpdateInterval: Int32 = 60
    public var pickerPresented = false

    public let isImport: Bool

    public init(importRequest: NewProfileView.ImportRequest? = nil, localImportRequest: NewProfileView.LocalImportRequest? = nil) {
        isImport = importRequest != nil
        super.init()
        if let importRequest {
            profileName = importRequest.name
            profileType = .remote
            remotePath = importRequest.url
        } else if let localImportRequest {
            profileName = localImportRequest.name
            profileType = .local
            fileImport = true
            fileURL = localImportRequest.fileURL
        }
    }

    public func resetFields() {
        profileName = ""
        profileType = .local
        fileImport = false
        fileURL = nil
        remotePath = ""
    }

    public func createProfile(
        environments: ExtensionEnvironments,
        dismiss: DismissAction? = nil,
        onSuccess: ((Profile) async -> Void)? = nil,
        sendUpdateNotification: Bool = true
    ) async {
        defer { isSaving = false }

        guard !profileName.isEmpty else {
            alert = AlertState(errorMessage: String(localized: "Missing profile name"))
            return
        }

        if profileType == .icloud, remotePath.isEmpty {
            alert = AlertState(errorMessage: String(localized: "Missing path"))
            return
        }

        if profileType == .remote, remotePath.isEmpty {
            alert = AlertState(errorMessage: String(localized: "Missing URL"))
            return
        }

        let createdProfile: Profile
        do {
            createdProfile = try await createProfileBackground()
        } catch {
            alert = AlertState(action: "create profile", error: error)
            return
        }

        if let onSuccess {
            await onSuccess(createdProfile)
        }
        if sendUpdateNotification {
            environments.profileUpdate.send()
        }
        createSucceeded = true
        dismiss?()

        #if os(macOS)
            resetFields()
        #endif
    }

    private nonisolated func createProfileBackground() async throws -> Profile {
        let preset = try await chainConfig()
        let nextProfileID = try await ProfileManager.nextID()

        var savePath = ""
        var remoteURL: String?
        var lastUpdated: Date?

        let profileName = await profileName
        let profileType = await profileType
        let fileImport = await fileImport
        let fileURL = await fileURL
        let remotePath = await remotePath
        let autoUpdate = await autoUpdate
        let autoUpdateInterval = await autoUpdateInterval

        if profileType == .local {
            let profileConfigDirectory = FilePath.sharedDirectory.appendingPathComponent("configs", isDirectory: true)
            let profileConfig = profileConfigDirectory.appendingPathComponent("config_\(nextProfileID).json")
            try await BlockingIO.run {
                let configContent: String
                if fileImport {
                    guard let fileURL else {
                        throw NSError(domain: "NewProfileViewModel", code: 0, userInfo: [NSLocalizedDescriptionKey: String(localized: "Missing file")])
                    }
                    configContent = try fileURL.withRequiredSecurityScopedAccess(
                        or: NSError(domain: "NewProfileViewModel", code: 0, userInfo: [NSLocalizedDescriptionKey: String(localized: "Missing access to selected file")])
                    ) {
                        try String(contentsOf: fileURL)
                    }
                } else {
                    configContent = preset
                }
                var error: NSError?
                LibboxCheckConfig(configContent, &error)
                if let error {
                    throw error
                }
                try FileManager.default.createDirectory(at: profileConfigDirectory, withIntermediateDirectories: true)
                try configContent.write(to: profileConfig, atomically: true, encoding: .utf8)
            }
            savePath = "configs/config_\(nextProfileID).json"
        } else if profileType == .icloud {
            let iCloudDirectory = FilePath.iCloudDirectory
            try await BlockingIO.run {
                if !FileManager.default.fileExists(atPath: iCloudDirectory.path) {
                    try FileManager.default.createDirectory(at: iCloudDirectory, withIntermediateDirectories: true)
                }
                let saveURL = iCloudDirectory.appendingPathComponent(remotePath, isDirectory: false)
                do {
                    _ = try String(contentsOf: saveURL)
                } catch {
                    try "{}".write(to: saveURL, atomically: true, encoding: .utf8)
                }
            }
            savePath = remotePath
        } else if profileType == .remote {
            let remoteContent = try await HTTPClient.getStringAsync(remotePath)
            try await BlockingIO.run {
                var error: NSError?
                LibboxCheckConfig(remoteContent, &error)
                if let error {
                    throw error
                }
            }
            let profileConfigDirectory = FilePath.sharedDirectory.appendingPathComponent("configs", isDirectory: true)
            let profileConfig = profileConfigDirectory.appendingPathComponent("config_\(nextProfileID).json")
            try await BlockingIO.run {
                try FileManager.default.createDirectory(at: profileConfigDirectory, withIntermediateDirectories: true)
                try remoteContent.write(to: profileConfig, atomically: true, encoding: .utf8)
            }
            savePath = "configs/config_\(nextProfileID).json"
            remoteURL = remotePath
            lastUpdated = .now
        }

        let uniqueProfileName = try await ProfileManager.uniqueName(profileName)

        // Create Profile object - GRDB will set its ID after insertion
        let profile = Profile(
            name: uniqueProfileName,
            type: profileType,
            path: savePath,
            remoteURL: remoteURL,
            autoUpdate: autoUpdate,
            autoUpdateInterval: autoUpdateInterval,
            lastUpdated: lastUpdated
        )
        try await ProfileManager.create(profile)

        if profileType == .remote {
            try await ProfileUpdateTask.configure()
        }

        // Return the profile object which now has its ID set by GRDB
        return profile
    }
}

extension NewProfileViewModel {
    @MainActor private func chainConfig() throws -> String {
        guard profileType == .local, !fileImport, chainEnabled else { return "{}" }
        func node(_ tag: String, _ host: String, _ port: String, _ password: String) throws -> [String: Any] {
            let ip = host.trimmingCharacters(in: .whitespacesAndNewlines)
            guard IPv4Address(ip) != nil || IPv6Address(ip) != nil,
                  let number = UInt16(port), number > 0, !password.isEmpty else {
                throw NSError(domain: "Chain", code: 1, userInfo: [NSLocalizedDescriptionKey: "请检查入口和落地的 IP、端口及密码"])
            }
            return ["type":"shadowsocks", "tag":tag, "server":ip, "server_port":Int(number),
                    "method":"aes-128-gcm", "password":password]
        }
        var paths: [[String: Any]]
        if useLinks {
            paths = try ChainImport.build(nodeLinks, mode: linkMode)
        } else {
            let first = try node("entry", entryHost, entryPort, entrySecret)
            var last = try node("exit", exitHost, exitPort, exitSecret)
            last["detour"] = "entry"
            paths = [first, last]
        }
        let template = #"""
        {"inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"auto_route":true}],
         "dns":{"servers":[{"type":"https","tag":"secure","server":"1.1.1.1","tls":{"server_name":"cloudflare-dns.com"},"detour":"exit"}],"final":"secure"},
         "route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"port":53,"action":"hijack-dns"}],"final":"exit"}}
        """#
        var config = try JSONSerialization.jsonObject(with: Data(template.utf8)) as! [String: Any]
        paths.append(["type":"direct","tag":"local"])
        config["outbounds"] = paths
        if directLAN || !chainRules.isEmpty {
            var route = config["route"] as! [String: Any]
            var rules = route["rules"] as! [[String: Any]]
            let custom = try ChainRules.parse(chainRules)
            if custom.contains(where: { $0["outbound"] as? String == "entry" }),
               !paths.contains(where: { $0["tag"] as? String == "entry" }) {
                throw NSError(domain: "Chain", code: 2, userInfo: [NSLocalizedDescriptionKey: "ENTRY 仅适用于至少两跳的串联模式"])
            }
            rules.append(contentsOf: custom)
            if directLAN {
                rules.append(["ip_is_private":true,"action":"route","outbound":"local"])
            }
            route["rules"] = rules
            config["route"] = route
        }
        if dot {
            var dns = config["dns"] as! [String: Any]
            var servers = dns["servers"] as! [[String: Any]]
            servers[0]["type"] = "tls"
            dns["servers"] = servers
            config["dns"] = dns
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted]), as: UTF8.self)
    }
}
