import Foundation
import ServiceManagement

enum HelperInstaller {
    /// UserDefaults key recording the app build whose plist the registered
    /// agent was loaded from.
    private static let registeredBuildKey = "helperRegisteredBuild"
    /// Set while an automatic re-registration is in progress, so a register
    /// that fails after the unregister is retried on the next launch instead of
    /// leaving the agent unregistered for good.
    private static let refreshPendingKey = "helperRefreshPending"

    static var service: SMAppService {
        SMAppService.agent(plistName: BuildConfig.helperPlistName)
    }

    private static var currentBuild: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
    }

    /// One code path for every configuration. Debug used to bootstrap the helper
    /// with launchctl instead, which meant nobody ever exercised SMAppService
    /// outside a release build — and release builds could not register at all.
    ///
    /// launchd reads the agent plist only at registration, so an agent that is
    /// already registered keeps its old Mach services (a build predating the
    /// extension's own `…helper.ext` service would leave Mail unable to connect).
    /// Unregistering first makes it reload the plist.
    static func install() throws {
        if service.status == .enabled {
            try? service.unregister()
        }
        try service.register()
        UserDefaults.standard.set(currentBuild, forKey: registeredBuildKey)
    }

    /// Re-registers an enabled agent once per app build, so updating Alp picks
    /// up plist changes (e.g. a new Mach service) without the user having to
    /// click "Reinstall Helper". Does nothing for a missing or user-disabled agent.
    static func refreshRegistrationIfStale() {
        let defaults = UserDefaults.standard
        guard service.status == .enabled || defaults.bool(forKey: refreshPendingKey),
              defaults.string(forKey: registeredBuildKey) != currentBuild
        else { return }
        defaults.set(true, forKey: refreshPendingKey)
        do {
            try install()
            defaults.removeObject(forKey: refreshPendingKey)
        } catch {
            // Leave the flag set; the Setup view shows the unregistered state
            // and the next launch retries.
        }
    }

    static func uninstall() throws {
        try service.unregister()
    }
}
