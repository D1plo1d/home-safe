import Foundation
import LocalAuthentication
import Security

/// The app's lock on the vault, in place of a browser's passkey: 32 random bytes in the
/// phone's keychain, which gives them out for the person's face, finger or passcode.
/// They stay on this phone: in no backup, in no iCloud, and gone if its passcode is
/// taken off.
enum Locks {
    static let service = "home-secure.vault"

    struct Failure: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }

    /// What the phone opens with, for the words on screen.
    static var name: String {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return "your passcode" }
        return switch context.biometryType {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        default: "your passcode"
        }
    }

    /// The simulator has no passcode to protect anything with.
    #if targetEnvironment(simulator)
    static let simulated = true
    #else
    static let simulated = false
    #endif

    private static func item(_ credential: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: credential,
         kSecUseDataProtectionKeychain: true]
    }

    static func random(_ count: Int) throws -> Data {
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw Failure("This phone gave no random numbers.") }
        return bytes
    }

    static func make() throws -> (credential: String, secret: Data) {
        let credential = try random(16).base64EncodedString()
        let secret = try random(32)
        var new = item(credential)
        new[kSecValueData] = secret
        if simulated {
            new[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        } else {
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, nil) else {
                throw Failure("This phone cannot keep a lock.")
            }
            new[kSecAttrAccessControl] = access
        }
        let status = SecItemAdd(new as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw Failure(status == errSecNotAvailable || status == errSecDecode || status == errSecAuthFailed
                ? "Set a passcode on this iPhone first: it is what protects your devices."
                : "This phone did not keep the lock (\(status)).")
        }
        return (credential, secret)
    }

    /// Which of these are here. Asks nobody for anything.
    static func here(_ credentials: [String]) -> String? {
        var query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
                                      kSecUseDataProtectionKeychain: true,
                                      kSecMatchLimit: kSecMatchLimitAll, kSecReturnAttributes: true]
        let quiet = LAContext()
        quiet.interactionNotAllowed = true
        query[kSecUseAuthenticationContext] = quiet
        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess, let items = found as? [[String: Any]] else { return nil }
        let mine = Set(items.compactMap { $0[kSecAttrAccount as String] as? String })
        return credentials.first(where: mine.contains)
    }

    /// The bytes of one of these. With a context that has just been used, nobody is
    /// asked again.
    static func open(_ credentials: [String], with context: LAContext, saying reason: String = "Open your devices") async throws -> (credential: String, secret: Data) {
        guard let credential = here(credentials) else {
            throw Failure("This phone does not have the lock any more. Use your backup code, or have another phone or computer let it in.")
        }
        if !simulated {
            do {
                try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            } catch let error as LAError where [.userCancel, .appCancel, .systemCancel].contains(error.code) {
                throw Failure("Still locked.")
            }
        }
        var query = item(credential)
        query[kSecReturnData] = true
        query[kSecUseAuthenticationContext] = context
        let asked = query as CFDictionary
        // Not on the main thread: it may wait for the person.
        let (status, data) = await Task.detached { () -> (OSStatus, Data?) in
            var found: CFTypeRef?
            let status = SecItemCopyMatching(asked, &found)
            return (status, found as? Data)
        }.value
        guard status == errSecSuccess, let data else { throw Failure("The lock did not open (\(status)).") }
        return (credential, data)
    }

    static func forgetAll() {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecUseDataProtectionKeychain: true] as CFDictionary)
    }
}
