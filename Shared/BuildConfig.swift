import Foundation

/// App-wide identifiers. Contributors building with their own Team ID
/// can change DEVELOPMENT_TEAM in Project.swift — Xcode's Automatic
/// signing will handle the rest.
enum BuildConfig {
    static let teamID = "3G6WR6H4M5"
    /// Mach service for the main app: the full `GPGHelperProtocol`.
    static let helperMachService = "app.alp.Alp.helper"
    /// Mach service for the Mail extension: only `GPGMailHelperProtocol`.
    /// Must match the second `MachServices` key in app.alp.Alp.helper.plist and
    /// the extension's mach-lookup entitlement.
    static let extensionMachService = "app.alp.Alp.helper.ext"
    static let appGroup = "group.app.alp.Alp"
    static let helperPlistName = "app.alp.Alp.helper.plist"

    static let appBundleID = "app.alp.Alp"
    static let extensionBundleID = "app.alp.Alp.extension"
    static let helperBundleID = "app.alp.Alp.helper"
    static let pinentryBundleID = "app.alp.Alp.pinentry"

    /// UserDefaults keys read across target boundaries (app writes, extension
    /// reads). Kept here so the literal can't drift between the two targets.
    enum DefaultsKey {
        /// "Encrypt to my own key" toggle (default ON).
        static let encryptToSelf = "encryptToMyOwnKey"
    }

    private static let teamAnchor =
        "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""

    /// Requirement used by the app and the Mail extension to validate that
    /// the peer they're connecting to is the Alp helper signed by us. Pinning
    /// the bundle identifier prevents a same-Team-ID binary other than the
    /// helper from impersonating the XPC server.
    static let helperRequirement =
        "\(teamAnchor) and identifier \"\(helperBundleID)\""

    /// Requirement for connections on the app's Mach service: only the main
    /// app. No other same-Team-ID binary (the extension included) may attach.
    static let appClientRequirement =
        "\(teamAnchor) and identifier \"\(appBundleID)\""

    /// Requirement for connections on the extension's Mach service: only the
    /// Mail extension, and that service exports only the reduced interface.
    static let extensionClientRequirement =
        "\(teamAnchor) and identifier \"\(extensionBundleID)\""

    /// Requirement the embedded AlpPinentry must satisfy before the helper
    /// points gpg-agent (and so every passphrase) at it.
    static let pinentryRequirement =
        "\(teamAnchor) and identifier \"\(pinentryBundleID)\""
}
