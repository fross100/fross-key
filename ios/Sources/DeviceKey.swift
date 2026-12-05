import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Device-bound P-256 key living in the Secure Enclave.
///
/// Access control is `.biometryCurrentSet`: the key is only usable after a
/// successful Face ID / Touch ID, and enrolling a new face or finger invalidates
/// it. No device-passcode fallback — that would weaken the factor.
enum DeviceKeyError: Error, LocalizedError {
    case enclaveUnavailable
    case accessControlFailed
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .enclaveUnavailable: "This device has no Secure Enclave."
        case .accessControlFailed: "Could not construct the biometric access policy."
        case .keychain(let status): "Keychain error \(status)."
        }
    }
}

struct DeviceKey {
    private static let service = "net.frosskey.devicekey"
    private static let account = "primary"

    /// Load the existing key, or create one on first launch.
    static func loadOrCreate() throws -> SecureEnclave.P256.Signing.PrivateKey {
        if let existing = try load() { return existing }
        return try create()
    }

    static func create() throws -> SecureEnclave.P256.Signing.PrivateKey {
        guard SecureEnclave.isAvailable else { throw DeviceKeyError.enclaveUnavailable }

        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.privateKeyUsage, .biometryCurrentSet],
                &error
            )
        else {
            throw DeviceKeyError.accessControlFailed
        }

        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        try store(key.dataRepresentation)
        return key
    }

    static func load() throws -> SecureEnclave.P256.Signing.PrivateKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw DeviceKeyError.keychain(status)
        }
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
    }

    private static func store(_ data: Data) throws {
        let attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ] as CFDictionary)

        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw DeviceKeyError.keychain(status) }
    }

    /// Uncompressed SEC1 point (65 bytes: 04 || X || Y), hex encoded.
    static func publicKeyHex(_ key: SecureEnclave.P256.Signing.PrivateKey) -> String {
        key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
    }

    /// Sign and return lowercase hex of the fixed 64-byte r||s form.
    ///
    /// The Secure Enclave prompts for biometrics here because the key was created
    /// with `.biometryCurrentSet`. Callers pass the canonical `signing_bytes` line.
    static func sign(_ key: SecureEnclave.P256.Signing.PrivateKey, message: String) throws -> String {
        let signature = try key.signature(for: Data(message.utf8))
        return signature.rawRepresentation.map { String(format: "%02x", $0) }.joined()
    }
}
