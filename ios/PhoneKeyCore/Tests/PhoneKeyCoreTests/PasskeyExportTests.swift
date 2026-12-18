import CryptoKit
import XCTest
@testable import PhoneKeyCore

/// Moving passkeys to Passbubble (§10 "Exportable passkeys", §5 `passkeys.export`).
final class PasskeyExportTests: XCTestCase {
    private var store: MemoryStore!
    private var keys: SoftwareKeys!
    private var ui: ScriptedUI!
    private var authenticator: Authenticator!
    private var session: CTAPSession!
    private var exportable = true
    private let clientDataHash = Data(SHA256.hash(data: Data("client data".utf8)))

    override func setUp() {
        store = MemoryStore()
        keys = SoftwareKeys()
        ui = ScriptedUI()
        authenticator = Authenticator(store: store, keys: keys, ui: ui, pins: MemoryPinStorage())
        authenticator.makesExportablePasskeys = { [unowned self] in self.exportable }
        session = CTAPSession()
    }

    private func call(_ command: UInt8, _ params: CBOR) async -> (UInt8, CBOR?) {
        let response = await authenticator.handle(Data([command]) + params.encoded, session: session)
        let body = response.count > 1 ? try? CBOR.decode(Data(response.dropFirst())) : nil
        return (response[0], body)
    }

    /// Registers and returns the stored credential and the public key from authData.
    private func register(rpId: String = "github.com", user: String = "alice", rk: Bool = true,
                          hmacSecret: Bool = false) async throws -> (StoredCredential, P256.Signing.PublicKey) {
        var pairs: [CBOR.Pair] = [
            .init(.int(1), .bytes(clientDataHash)),
            .init(.int(2), .map([.text("id"): .text(rpId), .text("name"): .text("GitHub")])),
            .init(.int(3), .map([.text("id"): .bytes(Data("id-\(user)".utf8)), .text("name"): .text(user),
                                 .text("displayName"): .text(user.capitalized)])),
            .init(.int(4), .array([.map([.text("alg"): .int(-7), .text("type"): .text("public-key")])])),
            .init(.int(7), .map([.text("rk"): .bool(rk)])),
        ]
        if hmacSecret { pairs.append(.init(.int(6), .map([.text("hmac-secret"): .bool(true)]))) }
        let (status, body) = await call(0x01, .map(pairs))
        XCTAssertEqual(status, 0)
        let authData = [UInt8](try XCTUnwrap(body?[2]?.bytes))
        let idLength = Int(authData[53]) << 8 | Int(authData[54])
        let id = Data(authData[55..<(55 + idLength)])
        let cose = try CBOR.decode(Data(authData[(55 + idLength)...]).prefix(77))
        let x963 = Data([0x04]) + (try XCTUnwrap(cose[-2]?.bytes)) + (try XCTUnwrap(cose[-3]?.bytes))
        return (try XCTUnwrap(store.credential(id: id)), try P256.Signing.PublicKey(x963Representation: x963))
    }

    private func signIn(rpId: String = "github.com") async throws -> (counter: UInt32, valid: (P256.Signing.PublicKey) -> Bool) {
        let (status, body) = await call(0x02, .map([.int(1): .text(rpId), .int(2): .bytes(clientDataHash)]))
        XCTAssertEqual(status, 0)
        let authData = try XCTUnwrap(body?[2]?.bytes)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: try XCTUnwrap(body?[3]?.bytes))
        let bytes = [UInt8](authData)
        let counter = bytes[33..<37].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        return (counter, { $0.isValidSignature(signature, for: authData + self.clientDataHash) })
    }

    // MARK: Key classes

    func testExportablePasskeySignsAndReportsCounterZero() async throws {
        let (credential, publicKey) = try await register()
        XCTAssertTrue(credential.exportable)
        XCTAssertEqual(credential.publicKey, publicKey.x963Representation)
        XCTAssertNil(keys.keys[credential.id], "no Secure Enclave key of its own")
        XCTAssertNotNil(keys.keys[Authenticator.wrapKeyId], "the wrap key")
        XCTAssertNotNil(keys.sealed[try XCTUnwrap(credential.sealedKey)], "the key, sealed to the wrap key")

        for _ in 0..<2 {
            let (counter, valid) = try await signIn()
            XCTAssertEqual(counter, 0, "as synced passkeys and Passbubble do")
            XCTAssertTrue(valid(publicKey))
        }
        XCTAssertEqual(keys.unwrapCalls, 2, "one unwrap per signature")
        XCTAssertEqual(store.credential(id: credential.id)?.signCount, 2, "the app still counts uses")
    }

    func testWhatStaysInTheSecureEnclave() async throws {
        let (ssh, _) = try await register(rpId: "ssh:phonekey")
        XCTAssertFalse(ssh.exportable, "OpenSSH keys")
        let (luks, _) = try await register(rpId: "io.systemd.cryptsetup", rk: false, hmacSecret: true)
        XCTAssertFalse(luks.exportable, "hmac-secret (LUKS)")
        let (nonResident, _) = try await register(rpId: "example.com", rk: false)
        XCTAssertFalse(nonResident.exportable, "security keys without a passkey")
        exportable = false
        let (off, _) = try await register(rpId: "example.org")
        XCTAssertFalse(off.exportable, "the setting is off by default")
        XCTAssertNotNil(keys.keys[off.id])
        let (counter, _) = try await signIn(rpId: "example.org")
        XCTAssertEqual(counter, 1, "Enclave keys keep their counter")
    }

    func testCredentialManagementListsTheStoredPublicKey() async throws {
        let (credential, publicKey) = try await register()
        let (_, ka) = await call(0x06, .map([.int(1): .int(2), .int(2): .int(2)]))
        let cose = try XCTUnwrap(ka?[1])
        let x963 = Data([0x04]) + (try XCTUnwrap(cose[-2]?.bytes)) + (try XCTUnwrap(cose[-3]?.bytes))
        let platform = P256.KeyAgreement.PrivateKey()
        let shared = try PinUvAuthProtocol.two.sharedSecret(platform, with: try P256.KeyAgreement.PublicKey(x963Representation: x963))
        let raw = [UInt8](platform.publicKey.x963Representation)
        let (_, tokenBody) = await call(0x06, .map([
            .int(1): .int(2), .int(2): .int(6),
            .int(3): .map([.int(1): .int(2), .int(3): .int(-25), .int(-1): .int(1),
                           .int(-2): .bytes(Data(raw[1...32])), .int(-3): .bytes(Data(raw[33...64]))]),
            .int(9): .int(0x04),
        ]))
        let token = try PinUvAuthProtocol.two.decrypt(key: shared, try XCTUnwrap(tokenBody?[2]?.bytes))
        let params = CBOR.map([.int(1): .bytes(Authenticator.rpIdHash("github.com"))])
        let mac = PinUvAuthProtocol.two.authenticate(key: token, Data([0x04]) + params.encoded)
        let (status, body) = await call(0x0A, .map([.int(1): .int(4), .int(2): params, .int(3): .int(2), .int(4): .bytes(mac)]))
        XCTAssertEqual(status, 0)
        XCTAssertEqual(body?[7]?["id"]?.bytes, credential.id)
        let listed = try XCTUnwrap(body?[8])
        XCTAssertEqual(Data([0x04]) + (try XCTUnwrap(listed[-2]?.bytes)) + (try XCTUnwrap(listed[-3]?.bytes)),
                       publicKey.x963Representation)
    }

    // MARK: The export file

    func testBitwardenExport() async throws {
        let (first, firstKey) = try await register(user: "alice")
        let (second, _) = try await register(rpId: "example.com", user: "bob")
        exportable = false
        _ = try await register(rpId: "enclave.example", user: "carol")

        let offered = authenticator.exportablePasskeys()
        XCTAssertEqual(offered.map(\.id), [second.id, first.id], "exportable only, by site")
        let touchID = ScriptedUI.Authorization()
        let file = try await authenticator.exportFile(of: offered, authorization: touchID)
        XCTAssertEqual(keys.unwrapCalls, 2)
        XCTAssertTrue(keys.lastAuthorization === touchID, "one Touch ID for the whole export")

        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: file) as? [String: Any])
        XCTAssertEqual(json["encrypted"] as? Bool, false)
        let items = try XCTUnwrap(json["items"] as? [[String: Any]])
        XCTAssertEqual(items.count, 2, "one item per passkey")
        let item = try XCTUnwrap(items.last)
        XCTAssertEqual(item["type"] as? Int, 1)
        XCTAssertEqual(item["name"] as? String, "GitHub")
        let login = try XCTUnwrap(item["login"] as? [String: Any])
        XCTAssertEqual(login["username"] as? String, "alice")
        XCTAssertEqual((login["uris"] as? [[String: String]])?.first?["uri"], "https://github.com")
        let fido = try XCTUnwrap((login["fido2Credentials"] as? [[String: String]])?.first)
        XCTAssertEqual(fido["credentialId"], "b64." + first.id.base64URLEncodedString)
        XCTAssertEqual(fido["keyType"], "public-key")
        XCTAssertEqual(fido["keyAlgorithm"], "ECDSA")
        XCTAssertEqual(fido["keyCurve"], "P-256")
        XCTAssertEqual(fido["rpId"], "github.com")
        XCTAssertEqual(fido["userHandle"], Data("id-alice".utf8).base64URLEncodedString)
        XCTAssertEqual(fido["userName"], "alice")
        XCTAssertEqual(fido["userDisplayName"], "Alice")
        XCTAssertEqual(fido["counter"], "0")
        XCTAssertEqual(fido["discoverable"], "true")
        XCTAssertNotNil(fido["creationDate"].flatMap { ISO8601DateFormatter().date(from: String($0.prefix(19)) + "Z") })

        // PKCS#8 with the public key: what Passbubble and WebCrypto read.
        let der = try XCTUnwrap(Self.base64URLDecode(try XCTUnwrap(fido["keyValue"])))
        XCTAssertEqual(der.count, 138)
        XCTAssertEqual([UInt8](der.prefix(4)), [0x30, 0x81, 0x87, 0x02], "PrivateKeyInfo")
        let key = try P256.Signing.PrivateKey(derRepresentation: der)
        XCTAssertEqual(key.publicKey.x963Representation, firstKey.x963Representation, "the passkey's own key")
    }

    func testExportSkipsEnclavePasskeys() async throws {
        exportable = false
        let (enclave, _) = try await register()
        let file = try await authenticator.exportFile(of: [enclave], authorization: nil)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: file) as? [String: Any])
        XCTAssertEqual((json["items"] as? [Any])?.count, 0)
        XCTAssertEqual(keys.unwrapCalls, 0)
    }

    private static func base64URLDecode(_ s: String) -> Data? {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)
    }
}
