import ProjectDescription

let baseSettings: SettingsDictionary = [
    "SWIFT_VERSION": "6.3",
    "SWIFT_STRICT_CONCURRENCY": "complete",
    "MACOSX_DEPLOYMENT_TARGET": "26.0",
    "ALWAYS_SEARCH_USER_PATHS": "NO",
    "ENABLE_TESTABILITY": "YES",
    "ENABLE_HARDENED_RUNTIME": "YES",
    // Off: the three embed-script phases (LaunchAgent plist, AlpHelper,
    // AlpPinentry) copy first-party build products into the app bundle, and
    // during `xcodebuild archive` the sandbox's allow-list expands build
    // variables differently from the scripts themselves (BUILT_PRODUCTS_DIR
    // symlinks into InstallationBuildProductsLocation), denying the copies.
    "ENABLE_USER_SCRIPT_SANDBOXING": "NO",
    "SWIFT_EMIT_LOC_STRINGS": "YES",
    // Generate type-safe accessors for every entry in
    // Localizable.xcstrings so SwiftUI code can reference strings as
    // properties instead of as stringly-typed keys.
    "LOCALIZED_STRING_SWIFTUI_SUPPORT": "YES",
    "STRING_CATALOG_GENERATE_SYMBOLS": "YES",
    // Both version keys are placeholders for local/dev builds; the release
    // pipeline (scripts/build-release.sh) injects the real values from the git
    // tag via CURRENT_PROJECT_VERSION and MARKETING_VERSION. Without that
    // injection every build shipped CFBundleVersion "1", so the updater never saw
    // a newer build and no update could be offered.
    //
    // Convention: MARKETING_VERSION here is always one ahead of the last
    // official release (the next release's number), so dev builds never
    // masquerade as a shipped version and the update checker never offers a
    // dev build its own release as an "update". Bump after each release.
    "CURRENT_PROJECT_VERSION": "1",
    "MARKETING_VERSION": "0.9.5",
    "VERSIONING_SYSTEM": "apple-generic",
]

let project = Project(
    name: "Alp",
    options: .options(
        defaultKnownRegions: ["en"],
        developmentRegion: "en",
    ),
    // No SPM dependencies: updates are handled by the in-house notification-only
    // UpdateChecker (in-house, CryptoKit Ed25519 verification). Keeping the
    // dependency count at zero is part of the "small enough to audit" pitch.
    settings: .settings(base: baseSettings),
    targets: [
        // ── Main App ───────────────────────────────────────────────────
        .target(
            name: "Alp",
            destinations: .macOS,
            product: .app,
            bundleId: "app.alp.Alp",
            deploymentTargets: .macOS("26.0"),
            infoPlist: .file(path: "Alp/SupportingFiles/Info.plist"),
            sources: ["Alp/Sources/**", "Shared/**"],
            resources: ["Alp/Resources/**"],
            entitlements: .file(path: "Alp/SupportingFiles/Alp.entitlements"),
            scripts: [
                // SMAppService.agent(plistName:) requires the launchd plist at
                // Contents/Library/LaunchAgents/ inside the app bundle.
                // Destination + outputPaths use TARGET_BUILD_DIR, not
                // BUILT_PRODUCTS_DIR: during `xcodebuild archive` the two
                // diverge and the script sandbox derives its allow-list from
                // TARGET_BUILD_DIR — BUILT_PRODUCTS_DIR paths get denied.
                // Sources stay BUILT_PRODUCTS_DIR (dependency products land
                // there in both build styles).
                .post(
                    script: """
                    DEST="${TARGET_BUILD_DIR}/${CONTENTS_FOLDER_PATH}/Library/LaunchAgents"
                    mkdir -p "$DEST"
                    cp "${SRCROOT}/AlpHelper/SupportingFiles/app.alp.Alp.helper.plist" \
                       "$DEST/app.alp.Alp.helper.plist"
                    """,
                    name: "Copy LaunchAgent plist",
                    inputPaths: ["$(SRCROOT)/AlpHelper/SupportingFiles/app.alp.Alp.helper.plist"],
                    outputPaths: [
                        "$(TARGET_BUILD_DIR)/$(CONTENTS_FOLDER_PATH)/Library/LaunchAgents/app.alp.Alp.helper.plist",
                    ],
                    basedOnDependencyAnalysis: false,
                ),
                // Embed the AlpHelper command-line tool inside the app bundle so
                // SMAppService can locate it via BundleProgram = Contents/MacOS/AlpHelper.
                // Xcode's final bundle-signing step will re-sign the copied binary.
                .post(
                    script: """
                    cp "${BUILT_PRODUCTS_DIR}/AlpHelper" \
                       "${TARGET_BUILD_DIR}/${CONTENTS_FOLDER_PATH}/MacOS/AlpHelper"
                    """,
                    name: "Embed AlpHelper",
                    inputPaths: ["$(BUILT_PRODUCTS_DIR)/AlpHelper"],
                    outputPaths: ["$(TARGET_BUILD_DIR)/$(CONTENTS_FOLDER_PATH)/MacOS/AlpHelper"],
                    basedOnDependencyAnalysis: false,
                ),
                // Embed the AlpPinentry command-line tool. gpg-agent will
                // execute this binary via a stable shim path the
                // `configurePinentry` helper RPC writes into the user's
                // gpg-agent.conf, so it must live somewhere predictable
                // inside the bundle.
                .post(
                    script: """
                    DEST="${TARGET_BUILD_DIR}/${CONTENTS_FOLDER_PATH}/Helpers"
                    mkdir -p "$DEST"
                    cp "${BUILT_PRODUCTS_DIR}/AlpPinentry" "$DEST/AlpPinentry"
                    """,
                    name: "Embed AlpPinentry",
                    inputPaths: ["$(BUILT_PRODUCTS_DIR)/AlpPinentry"],
                    outputPaths: ["$(TARGET_BUILD_DIR)/$(CONTENTS_FOLDER_PATH)/Helpers/AlpPinentry"],
                    basedOnDependencyAnalysis: false,
                ),
            ],
            dependencies: [
                .target(name: "AlpExtension"),
                .target(name: "AlpHelper"),
                .target(name: "AlpPinentry"),
            ],
            // Debug and Release share one (unsandboxed) entitlements file — the
            // sandbox/no-sandbox split used to hide the fact that release builds
            // could never register the helper.
            settings: .settings(base: [
                "CODE_SIGN_IDENTITY": "Apple Development",
                "CODE_SIGN_STYLE": "Automatic",
                "DEVELOPMENT_TEAM": "3G6WR6H4M5",
                "ENABLE_HARDENED_RUNTIME": "YES",
                // Xcode 26 surfaces app-group membership in the
                // provisioning profile via this flag. Without it the
                // settings-side capabilities pane keeps nagging.
                "ENABLE_APP_GROUPS": "YES",
            ]),
        ),

        // ── Mail Extension ─────────────────────────────────────────────
        .target(
            name: "AlpExtension",
            destinations: .macOS,
            product: .appExtension,
            bundleId: "app.alp.Alp.extension",
            deploymentTargets: .macOS("26.0"),
            infoPlist: .file(path: "AlpExtension/SupportingFiles/Info.plist"),
            sources: [
                "AlpExtension/Sources/**",
                "Shared/**",
            ],
            resources: ["AlpExtension/Resources/**"],
            entitlements: .file(path: "AlpExtension/SupportingFiles/AlpExtension.entitlements"),
            settings: .settings(base: [
                "CODE_SIGN_IDENTITY": "Apple Development",
                "CODE_SIGN_STYLE": "Automatic",
                "DEVELOPMENT_TEAM": "3G6WR6H4M5",
                "ENABLE_HARDENED_RUNTIME": "YES",
                "ENABLE_APP_GROUPS": "YES",
            ]),
        ),

        // ── XPC Helper Daemon ──────────────────────────────────────────
        .target(
            name: "AlpHelper",
            destinations: .macOS,
            product: .commandLineTool,
            bundleId: "app.alp.Alp.helper",
            deploymentTargets: .macOS("26.0"),
            infoPlist: .file(path: "AlpHelper/SupportingFiles/Info.plist"),
            sources: [
                "AlpHelper/Sources/**",
                "Shared/**",
            ],
            // No resources, no entitlements = no sandbox (needs exec + filesystem for gpg)
            settings: .settings(base: [
                "CODE_SIGN_IDENTITY": "Apple Development",
                "CODE_SIGN_STYLE": "Automatic",
                "DEVELOPMENT_TEAM": "3G6WR6H4M5",
                "ENABLE_HARDENED_RUNTIME": "YES",
                "CREATE_INFOPLIST_SECTION_IN_BINARY": "YES",
                "OTHER_CODE_SIGN_FLAGS": "--identifier app.alp.Alp.helper",
                // Embedded in Alp.app by a script phase — must not install
                // itself into the archive as a standalone product (that turns
                // the archive multi-product and breaks -exportArchive).
                "SKIP_INSTALL": "YES",
            ]),
        ),

        // ── Pinentry (Assuan-speaking GUI passphrase prompt) ──────────
        .target(
            name: "AlpPinentry",
            destinations: .macOS,
            product: .commandLineTool,
            bundleId: "app.alp.Alp.pinentry",
            deploymentTargets: .macOS("26.0"),
            infoPlist: .file(path: "AlpPinentry/SupportingFiles/Info.plist"),
            sources: [
                "AlpPinentry/Sources/**",
            ],
            // No entitlements: pinentry runs as a child of gpg-agent in
            // the user's session and only needs Cocoa for the secure
            // text field. No sandbox, no XPC, no network.
            settings: .settings(base: [
                "CODE_SIGN_IDENTITY": "Apple Development",
                "CODE_SIGN_STYLE": "Automatic",
                "DEVELOPMENT_TEAM": "3G6WR6H4M5",
                "ENABLE_HARDENED_RUNTIME": "YES",
                "CREATE_INFOPLIST_SECTION_IN_BINARY": "YES",
                "OTHER_CODE_SIGN_FLAGS": "--identifier app.alp.Alp.pinentry",
                // Embedded in Alp.app by a script phase — see AlpHelper.
                "SKIP_INSTALL": "YES",
            ]),
        ),

        // ── Tests ──────────────────────────────────────────────────────
        // AlpHelper is a command-line tool and cannot be linked as a framework.
        // Compile its sources (excluding main.swift) directly into the test target.
        .target(
            name: "AlpTests",
            destinations: .macOS,
            product: .unitTests,
            bundleId: "app.alp.Alp.tests",
            deploymentTargets: .macOS("26.0"),
            sources: [
                .glob("Tests/**", excluding: ["Tests/LiveXPC/**"]),
                .glob("AlpHelper/Sources/**", excluding: ["AlpHelper/Sources/main.swift"]),
                .glob("Alp/Sources/**", excluding: ["Alp/Sources/AlpApp.swift"]),
                // The extension has no @main — its principal class is named in
                // Info.plist — so the whole directory compiles into the test
                // target as-is. Without this the RFC 3156 assembly in
                // SecurityHandler was never even built by the test bundle.
                .glob("AlpExtension/Sources/**"),
                // Assuan.swift only — main.swift is top-level code and cannot
                // be compiled into another target.
                .glob("AlpPinentry/Sources/**", excluding: ["AlpPinentry/Sources/main.swift"]),
                .glob("Shared/**"),
            ],
            dependencies: [],
        ),

        // ── Live XPC smoke tests ───────────────────────────────────────
        // Hosted in Alp.app on purpose: AlpHelper only accepts connections
        // from `app.alp.Alp` (BuildConfig.appClientRequirement; the extension
        // gets its own reduced service). A standalone test bundle is `app.alp.Alp.tests`
        // and the system kills its connection before any reply, so these
        // tests can only reach a real installed helper from inside the app's
        // own code-signing identity. Skips itself when no helper is running.
        .target(
            name: "AlpXPCTests",
            destinations: .macOS,
            product: .unitTests,
            bundleId: "app.alp.Alp.xpctests",
            deploymentTargets: .macOS("26.0"),
            sources: [
                .glob("Tests/LiveXPC/**"),
                .glob("Shared/**"),
            ],
            dependencies: [.target(name: "Alp")],
            settings: .settings(base: [
                "CODE_SIGN_IDENTITY": "Apple Development",
                "CODE_SIGN_STYLE": "Automatic",
                "DEVELOPMENT_TEAM": "3G6WR6H4M5",
            ]),
        ),
    ],
)
