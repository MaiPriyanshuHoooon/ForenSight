import CryptoKit
import Foundation
import Testing
@testable import LicenseCore

// Fixtures shared with tests/ForenSight.Tests/Functional/IosIssuerGoldenTests.cs. DEV key only.
// FORENSIGHT_REGEN_IOS_GOLDEN=1 rewrites the two Swift-issued fixtures the C# verifier then checks.

let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
let fixtures = repo.appendingPathComponent("tests/ForenSight.Tests/Resources/ios-issuer")
let regen = ProcessInfo.processInfo.environment["FORENSIGHT_REGEN_IOS_GOLDEN"] == "1"

func devKeys() throws -> SigningKeys {
    try SigningKeys.fromProvisioningJSON(Data(contentsOf: repo.appendingPathComponent("tests/ForenSight.Tests/Resources/dev-provisioning.json")))
}

func fields(_ payload: Data) throws -> [String: String] {
    try #require(JSONSerialization.jsonObject(with: payload) as? [String: String])
}

@Test func reissuesTheCsharpGoldenPayloadByteForByte() throws {
    let keys = try devKeys()
    let golden = try String(contentsOf: fixtures.appendingPathComponent("csharp-issued.forensight"), encoding: .utf8)
    let goldenPayload = try #require(LicenseCore.verifiedPayload(fileJSON: golden, publicKey: keys.publicKey))
    let f = try fields(goldenPayload)
    let wrapped = try #require(Data(base64Encoded: f["wrapped_content_key_b64"]!))
    let issued = try #require(LicenseCore.parseDateTimeOffset(f["issue_utc"]!))
    let expiry = try #require(LicenseCore.parseDateTimeOffset(f["expiry_utc"]!))

    let mine = try LicenseCore.issue(
        keys: keys, fingerprint: f["bound_fingerprint"]!, tier: f["feature_tier"]!, licensee: f["licensee"]!,
        days: Int((expiry - issued) / LicenseCore.ticksPerDay), issuedTicks: issued,
        keyMaterial: Data(base64Encoded: f["key_material_b64"]!), nonce: wrapped.prefix(12))

    #expect(mine.payload == goldenPayload)
    #expect(LicenseCore.verifiedPayload(fileJSON: mine.fileJSON, publicKey: keys.publicKey) == goldenPayload)
    // Envelope identical apart from the signature (CryptoKit's Ed25519 is randomised; both verify).
    let strip = { (s: String) in s.replacingOccurrences(of: #""signature_b64":"[^"]*""#, with: "", options: .regularExpression) }
    #expect(strip(mine.fileJSON) == strip(golden))

    let path = fixtures.appendingPathComponent("swift-reissued.forensight")
    if regen { try mine.fileJSON.write(to: path, atomically: true, encoding: .utf8) }
    let committed = try String(contentsOf: path, encoding: .utf8)
    #expect(LicenseCore.verifiedPayload(fileJSON: committed, publicKey: keys.publicKey) == goldenPayload)
}

@Test func randomPathFixtureIsSignedByTheDevKey() throws {
    let keys = try devKeys()
    let path = fixtures.appendingPathComponent("swift-random.forensight")
    if regen {
        let golden = try String(contentsOf: fixtures.appendingPathComponent("csharp-issued.forensight"), encoding: .utf8)
        let f = try fields(try #require(LicenseCore.verifiedPayload(fileJSON: golden, publicKey: keys.publicKey)))
        let fresh = try LicenseCore.issue(keys: keys, fingerprint: f["bound_fingerprint"]!, tier: "LAB",
                                          licensee: f["licensee"]!, days: 3650, issuedTicks: LicenseCore.ticks(from: Date()))
        try fresh.fileJSON.write(to: path, atomically: true, encoding: .utf8)
    }
    let p = try #require(LicenseCore.verifiedPayload(fileJSON: String(contentsOf: path, encoding: .utf8), publicKey: keys.publicKey))
    #expect(try fields(p)["feature_tier"] == "LAB")
}

struct RequestCase: Decodable { let Name: String; let Json: String; let Ok: Bool }

@Test func requestValidationMatchesLicenseRequestCodec() throws {
    let cases = try JSONDecoder().decode([RequestCase].self, from: Data(contentsOf: fixtures.appendingPathComponent("request-cases.json")))
    #expect(cases.count > 40)
    let mismatches = cases.filter { c in
        let ok = if case .success = LicenseCore.parseRequest(Data(c.Json.utf8)) { true } else { false }
        return ok != c.Ok
    }.map(\.Name)
    #expect(mismatches.isEmpty, "Swift disagrees with C# on: \(mismatches)")
}

@Test func requestFieldsAndBomHandling() throws {
    let json = #"{"schema":"forensight-license-request/1","fingerprint":"3169bd4ebd54a1e7b605e49bd29bde671b8c730f5f48ad2b94483f8959b00c32","medium":"PSSD T7","host_os":"Darwin","tool_version":"0.9.0","requested_utc":"2026-09-22T10:14:00+00:00"}"#
    let r = try LicenseCore.parseRequest(Data([0xEF, 0xBB, 0xBF] + Array(json.utf8))).get()
    #expect(r.medium == "PSSD T7")
    #expect(LicenseCore.formatU(r.requestedUtcTicks) == "2026-09-22 10:14:00Z")
}

@Test func issuerRefusesWhatTheCliRefuses() throws {
    let keys = try devKeys()
    let fp = String(repeating: "a", count: 64)
    let t = LicenseCore.ticks(from: Date())
    #expect(throws: LicenseError.self) { try LicenseCore.issue(keys: keys, fingerprint: fp.uppercased(), tier: "LAB", licensee: "x", days: 1, issuedTicks: t) }
    #expect(throws: LicenseError.self) { try LicenseCore.issue(keys: keys, fingerprint: fp, tier: "FULL", licensee: "x", days: 1, issuedTicks: t) }
    #expect(throws: LicenseError.self) { try LicenseCore.issue(keys: keys, fingerprint: fp, tier: "LAB", licensee: "x", days: 3651, issuedTicks: t) }
    #expect(throws: LicenseError.self) { try LicenseCore.issue(keys: keys, fingerprint: fp, tier: "LAB", licensee: " ", days: 1, issuedTicks: t) }
    #expect(throws: LicenseError.self) { try LicenseCore.issue(keys: keys, fingerprint: fp, tier: "LAB", licensee: "a\u{202E}b", days: 1, issuedTicks: t) }
}

@Test func provisioningBundleChecks() throws {
    #expect(throws: LicenseError.self) { try SigningKeys.fromProvisioningJSON(Data("{}".utf8)) }
    let wrongPub = #"{"ed25519_seed_b64":"\#(Data(count: 32).base64EncodedString())","ed25519_public_b64":"\#(Data(count: 32).base64EncodedString())","content_key_b64":"\#(Data(count: 32).base64EncodedString())"}"#
    #expect(throws: LicenseError.self) { try SigningKeys.fromProvisioningJSON(Data(wrongPub.utf8)) }
    let release = #"{"ed25519_seed_b64":"\#(Data(count: 32).base64EncodedString())","ed25519_public_b64":"","content_key_b64":""}"#
    #expect(throws: LicenseError.self) { try SigningKeys.fromProvisioningJSON(Data(release.utf8)) }
}

@Test func ledgerRowMatchesIssuanceLedger() {
    let t = LicenseCore.parseDateTimeOffset("2026-11-13T09:30:15.5+00:00")!
    let row = LicenseCore.ledgerRow(issuedTicks: t, licensee: "=SUM \"Co\"\n", tier: "LAB", fingerprint: "ab",
                                    medium: "-PSSD", expiryTicks: t + LicenseCore.ticksPerDay, toolVersion: "0.9.0")
    #expect(row == #""2026-11-13 09:30:15Z","'=SUM ""Co""","LAB","ab","'-PSSD","2026-11-14 09:30:15Z","0.9.0""#)
}
