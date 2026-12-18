import CryptoKit
import Foundation

// Moving passkeys to Passbubble (docs/protocol.md §10 "Exportable passkeys and
// moving to Passbubble", §5 `passkeys.export`). Passkeys in the Secure Enclave
// can never leave it; exportable passkeys have a software key that is stored
// only encrypted to a Secure Enclave key of its own and is in plain text in
// memory only while it signs or is exported.

extension Authenticator {
    /// Names the Secure Enclave key that exportable passkeys are encrypted to.
    /// A credential ID is 32 random bytes and never equals it.
    public static let wrapKeyId = Data(SHA256.hash(data: Data("net.geraldhofbauer.phonekey.export-wrap".utf8)))

    /// A new exportable key: its public key, and its private key sealed to
    /// the wrap key (made when first needed; encrypting needs no Touch ID).
    func makeExportableKey() throws -> (publicKey: Data, sealed: Data) {
        let key = P256.Signing.PrivateKey()
        let wrap: Data
        if let existing = try? keys.publicKey(id: Self.wrapKeyId) {
            wrap = existing
        } else {
            wrap = try keys.createKey(id: Self.wrapKeyId)
        }
        let sealed = try keys.encrypt(toPublicKey: wrap, plaintext: key.rawRepresentation)
        return (key.publicKey.x963Representation, sealed)
    }

    /// Signs with an exportable passkey: the Touch ID unwraps its key, the
    /// signature is made in software, and the plain key goes right after.
    func signExportable(_ sealed: Data, data: Data, reason: String,
                        authorization: TouchIDAuthorization?) async throws -> Data {
        var raw: Data
        do {
            raw = try await keys.unwrap(id: Self.wrapKeyId, ciphertext: sealed, reason: reason,
                                        authorization: authorization)
        } catch let status as CTAPStatus {
            throw status
        } catch {
            throw CTAPStatus.operationDenied
        }
        defer { raw.resetBytes(in: 0..<raw.count) }
        do {
            let key = try P256.Signing.PrivateKey(rawRepresentation: raw)
            return try key.signature(for: data).derRepresentation
        } catch {
            throw CTAPStatus.other
        }
    }

    /// The passkeys an export can offer.
    public func exportablePasskeys() -> [StoredCredential] {
        store.allCredentials().filter(\.exportable).sorted { ($0.rpId, $0.created) < ($1.rpId, $1.created) }
    }

    /// The Bitwarden export of `credentials` (exportable ones only), unwrapped
    /// with the one Touch ID `authorization` that the caller invalidates after.
    public func exportFile(of credentials: [StoredCredential], authorization: TouchIDAuthorization?) async throws -> Data {
        var passkeys: [PasskeyExport.Passkey] = []
        for credential in credentials {
            guard let sealed = credential.sealedKey else { continue }
            var raw = try await keys.unwrap(id: Self.wrapKeyId, ciphertext: sealed,
                                            reason: "Export passkeys", authorization: authorization)
            defer { raw.resetBytes(in: 0..<raw.count) }
            let key = try P256.Signing.PrivateKey(rawRepresentation: raw)
            passkeys.append(PasskeyExport.Passkey(credential: credential, privateKey: key))
        }
        return try PasskeyExport.bitwarden(passkeys)
    }
}

/// A Bitwarden JSON export with `fido2Credentials`, which Passbubble imports in
/// its app and in `pwmgr import --format bitwarden` (§5 `passkeys.export`).
public enum PasskeyExport {
    public struct Passkey {
        public let credential: StoredCredential
        public let privateKey: P256.Signing.PrivateKey

        public init(credential: StoredCredential, privateKey: P256.Signing.PrivateKey) {
            self.credential = credential
            self.privateKey = privateKey
        }
    }

    public static let mime = "application/json"

    public static func bitwarden(_ passkeys: [Passkey]) throws -> Data {
        let dates = ISO8601DateFormatter()
        dates.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let items = passkeys.map { passkey -> Item in
            let c = passkey.credential
            let fido = Fido2(
                credentialId: "b64." + c.id.base64URLEncodedString,
                keyValue: passkey.privateKey.derRepresentation.base64URLEncodedString, // PKCS#8
                rpId: c.rpId, rpName: c.rpName,
                userHandle: c.userId.base64URLEncodedString, userName: c.userName,
                userDisplayName: c.userDisplayName,
                discoverable: c.discoverable ? "true" : "false",
                creationDate: dates.string(from: c.created))
            // The site's own names; names given on the phone stay there.
            return Item(name: c.rpName ?? c.rpId,
                        login: Login(username: c.userName, uris: [URI(uri: "https://\(c.rpId)")],
                                     fido2Credentials: [fido]))
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(File(items: items))
    }

    private struct File: Encodable {
        var encrypted = false
        var folders: [String] = []
        var items: [Item]
    }

    private struct Item: Encodable {
        var type = 1
        var name: String
        var login: Login
    }

    private struct Login: Encodable {
        var username: String?
        var uris: [URI]
        var fido2Credentials: [Fido2]
    }

    private struct URI: Encodable {
        var uri: String
    }

    private struct Fido2: Encodable {
        var credentialId: String
        var keyType = "public-key"
        var keyAlgorithm = "ECDSA"
        var keyCurve = "P-256"
        var keyValue: String
        var rpId: String
        var rpName: String?
        var userHandle: String
        var userName: String?
        var userDisplayName: String?
        var counter = "0"
        var discoverable: String
        var creationDate: String
    }
}
