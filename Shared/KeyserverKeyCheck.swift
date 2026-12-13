import Foundation

/// Binds a downloaded key blob to the address that was looked up. Keyservers,
/// WKD hosts and PKS pools return whatever they like, and the blob is imported
/// whole, so the preview must contain exactly one primary key that carries a
/// UID for the requested address.
enum KeyserverKeyCheck {
    enum Failure: Swift.Error, LocalizedError, Equatable {
        case noKey
        case multipleKeys
        case noMatchingUserID

        var errorDescription: String? {
            switch self {
            case .noKey:
                String(localized: "The server returned no usable key.")
            case .multipleKeys:
                String(localized: "The server returned several keys instead of one; refusing to import.")
            case .noMatchingUserID:
                String(localized: "The key does not have a user ID for this address; refusing to import.")
            }
        }
    }

    static func verify(preview: [GPGKeyInfo], email: String) throws -> GPGKeyInfo {
        guard let key = preview.first else { throw Failure.noKey }
        guard preview.count == 1 else { throw Failure.multipleKeys }
        let wanted = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard key.emails.contains(wanted) else { throw Failure.noMatchingUserID }
        return key
    }
}
