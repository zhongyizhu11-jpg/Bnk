import Foundation
import GRDB
import Libbox

public extension Profile {
    nonisolated func updateRemoteProfile() async throws {
        if type != .remote {
            return
        }
        guard let profileID = id else { throw CancellationError() }
        let url = remoteURL
        let oldContent = try await readAsync()
        let remoteContent = try await HTTPClient.getStringAsync(url)
        try await BlockingIO.run {
            var error: NSError?
            LibboxCheckConfig(remoteContent, &error)
            if let error {
                throw error
            }
        }
        try Task.checkCancellation()
        guard let current = try await ProfileManager.get(profileID), current.remoteURL == url, current.type == .remote, current.path == path, try await readAsync() == oldContent else { throw CancellationError() }
        if oldContent != remoteContent {
            try await writeAsync(remoteContent)
            do {
                try await onProfileUpdated()
            } catch {
                if try await readAsync() == remoteContent {
                    try await writeAsync(oldContent)
                    try await onProfileUpdated()
                }
                throw error
            }
        }
        let updated = Date()
        try await ProfileManager.updateLastUpdated(profileID, updated)
        await MainActor.run { lastUpdated = updated }
    }

    nonisolated func onProfileUpdated() async throws {
        if await SharedPreferences.selectedProfileID.get() == id {
            if let profile = try? await ExtensionProfile.load() {
                if await profile.status == .connected {
                    try await profile.reloadService()
                }
            }
        }
    }
}

public extension Profile {
    static let minAutoUpdateInterval: TimeInterval = 15 * 60
    static let defaultAutoUpdateInterval: TimeInterval = 60 * 60

    var autoUpdateIntervalOrDefault: TimeInterval {
        if autoUpdateInterval > 0 {
            return max(TimeInterval(autoUpdateInterval) * 60, Profile.minAutoUpdateInterval)
        } else {
            return Profile.defaultAutoUpdateInterval
        }
    }
}
