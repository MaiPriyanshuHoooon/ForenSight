import CryptoKit
import Foundation

// Swift twin of src/ForenSight.Modules/licensing (LicenseModel, LicenseRequest, DevProvisioning.IssueLicense).
// Golden tests pin it byte-for-byte to the C# payload format; the C# LicenseGate is the verifier.

public struct LicenseError: Error, CustomStringConvertible, Equatable {
    public let description: String
    init(_ d: String) { description = d }
}

/// The signing secrets from a provisioning bundle. Never logged, never described.
public struct SigningKeys {
    public let seed: Data
    public let contentKey: Data

    public init(seed: Data, contentKey: Data) throws {
        guard seed.count == 32, contentKey.count == 32 else { throw LicenseError("seed and content key must each be 32 bytes.") }
        self.seed = seed
        self.contentKey = contentKey
    }

    public var publicKey: Data { (try! Curve25519.Signing.PrivateKey(rawRepresentation: seed)).publicKey.rawRepresentation }

    /// Parse dev-provisioning.json (DevProvisioning.Bundle). Errors never quote a value from the file.
    public static func fromProvisioningJSON(_ data: Data) throws -> SigningKeys {
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let s = o["ed25519_seed_b64"] as? String, let p = o["ed25519_public_b64"] as? String,
              let c = o["content_key_b64"] as? String
        else { throw LicenseError("not a ForenSight provisioning bundle (needs ed25519_seed_b64, ed25519_public_b64, content_key_b64).") }
        guard let seed = Data(base64Encoded: s), let pub = Data(base64Encoded: p), let ck = Data(base64Encoded: c)
        else { throw LicenseError("a provisioning field is not valid base64.") }
        guard !ck.isEmpty else { throw LicenseError("this is the RELEASE bundle (no content key) — import the LICENCE bundle.") }
        let keys = try SigningKeys(seed: seed, contentKey: ck)
        guard keys.publicKey == pub else { throw LicenseError("the seed does not match the bundle's public key — the file is corrupt.") }
        return keys
    }
}

/// A validated customer request (LicenseRequestFile). Carries no authority.
public struct LicenseRequest: Equatable {
    public let fingerprint, medium, hostOs, toolVersion: String
    public let requestedUtcTicks: Int64
}

public enum LicenseCore {
    public static let requestSchema = "forensight-license-request/1"
    public static let tiers = ["LIVE", "LAB"]
    public static let ledgerHeader = "issued_utc,licensee,tier,bound_fingerprint,medium,expiry_utc,tool_version"
    static let maxField = 256
    static let ticksPerSecond: Int64 = 10_000_000
    static let ticksPerDay: Int64 = 864_000_000_000
    static let unixEpochTicks: Int64 = 621_355_968_000_000_000
    static let maxTicks: Int64 = 3_155_378_975_999_999_999

    public static func ticks(from date: Date) -> Int64 {
        unixEpochTicks + Int64((date.timeIntervalSince1970 * Double(ticksPerSecond)).rounded(.down))
    }

    // MARK: request — mirrors LicenseRequestCodec.TryParse (parity table: request-cases.json)

    public static func parseRequest(_ raw: Data) -> Result<LicenseRequest, LicenseError> {
        var bytes = raw
        if bytes.starts(with: [0xEF, 0xBB, 0xBF]) { bytes = bytes.dropFirst(3) } // File.ReadAllText strips it
        let text = String(decoding: bytes, as: UTF8.self) // invalid UTF-8 → U+FFFD, as ReadAllText does
        func shape(_ why: String) -> Result<LicenseRequest, LicenseError> {
            .failure(LicenseError("not valid JSON in the ForenSight licence-request shape (\(why))."))
        }
        guard let any = StrictJSON.parse(text) else { return shape("unparseable JSON") }
        if any is NSNull { return .failure(LicenseError("the request file deserialised to null.")) }
        guard let o = any as? [String: Any] else { return shape("top level is not an object") }

        var fields: [String: String?] = [:]
        for k in ["schema", "fingerprint", "medium", "host_os", "tool_version", "requested_utc"] {
            switch o[k] {
            case nil, is NSNull: fields[k] = .some(nil)
            case let s as String: fields[k] = s
            default: return shape("'\(k)' is not a string")
            }
        }
        var requested: Int64 = 0
        if let rs = fields["requested_utc"]! {
            guard let t = parseDateTimeOffset(rs) else { return shape("'requested_utc' is not an ISO 8601 date") }
            requested = t
        } else if o["requested_utc"] is NSNull {
            return shape("'requested_utc' is null")
        }

        let schema = fields["schema"]!
        if schema != requestSchema {
            let shown = schema.map { String(String.UnicodeScalarView($0.unicodeScalars.filter { !isControl($0.value) }).prefix(64)) } ?? "(absent)"
            return .failure(LicenseError("unrecognised schema '\(shown)' — expected '\(requestSchema)'. This is not a ForenSight licence request, or it was produced by an incompatible version."))
        }
        guard let fp = fields["fingerprint"]!, isFingerprint(fp) else {
            return .failure(LicenseError("the fingerprint is not 64 lowercase hex characters. A licence must bind to a real device fingerprint; nothing else is signed."))
        }
        var vals: [String] = []
        for name in ["medium", "host_os", "tool_version"] {
            let v = fields[name]! ?? ""
            if isNullOrWhiteSpace(v) { return .failure(LicenseError("the '\(name)' field is empty.")) }
            if v.utf16.count > maxField { return .failure(LicenseError("the '\(name)' field is longer than \(maxField) characters.")) }
            if v.utf16.contains(where: isDisplayHazard) { return .failure(LicenseError("the '\(name)' field contains control or text-direction characters.")) }
            vals.append(v)
        }
        if requested == 0 { return .failure(LicenseError("the 'requested_utc' timestamp is missing or unset.")) }
        return .success(LicenseRequest(fingerprint: fp, medium: vals[0], hostOs: vals[1], toolVersion: vals[2], requestedUtcTicks: requested))
    }

    public static func isFingerprint(_ s: String) -> Bool {
        s.utf8.count == 64 && s.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    /// Operator-typed licensee: the CLI's non-blank rule, plus the request fields' display-hazard and length rules.
    public static func licenseeProblem(_ s: String) -> String? {
        if isNullOrWhiteSpace(s) { return "Licensee must name the customer — it is what the ledger is searched by." }
        if s.utf16.count > maxField { return "Licensee is longer than \(maxField) characters." }
        if s.utf16.contains(where: isDisplayHazard) { return "Licensee contains control or text-direction characters." }
        return nil
    }

    // .NET char semantics: per UTF-16 unit, surrogate halves are neither control, format nor whitespace.
    static func isControl(_ u: UInt32) -> Bool { u < 0x20 || (0x7F...0x9F).contains(u) }
    static func isDisplayHazard(_ u: UInt16) -> Bool {
        guard let s = Unicode.Scalar(u) else { return false }
        return isControl(UInt32(u)) || s.properties.generalCategory == .format
    }
    static func isNullOrWhiteSpace(_ v: String) -> Bool {
        v.utf16.allSatisfy { Unicode.Scalar($0)?.properties.isWhitespace ?? false }
    }

    // MARK: issue — mirrors DevProvisioning.IssueLicense + LicenseCodec.WriteLicenseFile

    public struct Issued {
        public let fileJSON: String
        public let payload: Data
        public let issuedTicks, expiryTicks: Int64
    }

    /// keyMaterial/nonce are injectable for golden tests only; the app always passes nil (fresh random).
    public static func issue(keys: SigningKeys, fingerprint: String, tier: String, licensee: String, days: Int,
                             issuedTicks: Int64, keyMaterial: Data? = nil, nonce: Data? = nil) throws -> Issued {
        guard isFingerprint(fingerprint) else { throw LicenseError("fingerprint must be 64 lowercase hex characters") }
        guard tiers.contains(tier) else { throw LicenseError("Unknown tier '\(tier)'. Known tiers: \(tiers.joined(separator: ", ")).") }
        guard (1...3650).contains(days) else { throw LicenseError("Validity must be between 1 and 3650 days.") }
        if let p = licenseeProblem(licensee) { throw LicenseError(p) }

        let km = keyMaterial ?? SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let fpBytes = Data(stride(from: 0, to: 64, by: 2).map { i -> UInt8 in
            let a = fingerprint.utf8.index(fingerprint.utf8.startIndex, offsetBy: i)
            return UInt8(String(fingerprint.utf8[a ..< fingerprint.utf8.index(a, offsetBy: 2)])!, radix: 16)!
        })
        let kek = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: fpBytes), salt: km,
                                         info: Data("ForenSight-entitlement-kek-v1".utf8), outputByteCount: 32)
        let n = try nonce.map { try AES.GCM.Nonce(data: $0) } ?? AES.GCM.Nonce()
        let wrapped = try AES.GCM.seal(keys.contentKey, using: kek, nonce: n).combined! // nonce ‖ ct ‖ tag, as LicenseCrypto.Seal

        let expiry = issuedTicks + Int64(days) * ticksPerDay
        let payloadJSON = "{\"licensee\":\(jsonString(licensee)),\"feature_tier\":\(jsonString(tier))," +
            "\"issue_utc\":\"\(formatTicks(issuedTicks))\",\"expiry_utc\":\"\(formatTicks(expiry))\"," + // STJ writes dates unescaped
            "\"bound_fingerprint\":\(jsonString(fingerprint)),\"key_material_b64\":\(jsonString(km.base64EncodedString()))," +
            "\"wrapped_content_key_b64\":\(jsonString(wrapped.base64EncodedString()))}"
        let payload = Data(payloadJSON.utf8)
        let sig = try Curve25519.Signing.PrivateKey(rawRepresentation: keys.seed).signature(for: payload)
        let file = "{\"payload_b64\":\(jsonString(payload.base64EncodedString())),\"signature_b64\":\(jsonString(sig.base64EncodedString()))}"
        return Issued(fileJSON: file, payload: payload, issuedTicks: issuedTicks, expiryTicks: expiry)
    }

    /// Returns the signed payload bytes if the licence file's signature verifies under publicKey.
    public static func verifiedPayload(fileJSON: String, publicKey: Data) -> Data? {
        guard let o = try? JSONSerialization.jsonObject(with: Data(fileJSON.utf8)) as? [String: Any],
              let p = (o["payload_b64"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let s = (o["signature_b64"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey),
              key.isValidSignature(s, for: p)
        else { return nil }
        return p
    }

    // MARK: ledger — mirrors IssuanceLedger.Append's row format

    public static func ledgerRow(issuedTicks: Int64, licensee: String, tier: String, fingerprint: String,
                                 medium: String, expiryTicks: Int64, toolVersion: String) -> String {
        [formatU(issuedTicks), licensee, tier, fingerprint, medium, formatU(expiryTicks), toolVersion].map(csv).joined(separator: ",")
    }

    static func csv(_ value: String) -> String {
        var v = String(decoding: value.utf16.filter { !isControl(UInt32($0)) }, as: UTF16.self)
        if let f = v.first, "=+-@".contains(f) { v = "'" + v }
        return "\"" + v.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }

    // MARK: System.Text.Json default-encoder string escaping

    static func jsonString(_ s: String) -> String {
        var out = "\""
        for u in s.utf16 {
            switch u {
            case 0x08: out += "\\b"
            case 0x09: out += "\\t"
            case 0x0A: out += "\\n"
            case 0x0C: out += "\\f"
            case 0x0D: out += "\\r"
            case 0x5C: out += "\\\\"
            case 0x20...0x7E where !"\"&'+<>`".utf16.contains(u): out.unicodeScalars.append(Unicode.Scalar(u)!)
            default: out += String(format: "\\u%04X", u)
            }
        }
        return out + "\""
    }

    // MARK: .NET ticks ↔ civil time (Hinnant's algorithms, proleptic Gregorian, UTC)

    static func daysFromCivil(_ y0: Int64, _ m: Int64, _ d: Int64) -> Int64 { // days since 1970-01-01
        let y = m <= 2 ? y0 - 1 : y0
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1
        return era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
    }

    static func civil(_ ticks: Int64) -> (y: Int64, m: Int64, d: Int64, h: Int64, mi: Int64, s: Int64, frac: Int64) {
        let rel = ticks - unixEpochTicks
        let days = Int64((Double(rel) / Double(ticksPerDay)).rounded(.down))
        var rem = rel - days * ticksPerDay
        let z = days + 719_468
        let era = (z >= 0 ? z : z - 146_096) / 146_097
        let doe = z - era * 146_097
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let d = doy - (153 * mp + 2) / 5 + 1
        let m = mp < 10 ? mp + 3 : mp - 9
        let frac = rem % ticksPerSecond; rem /= ticksPerSecond
        return (yoe + era * 400 + (m <= 2 ? 1 : 0), m, d, rem / 3600, rem / 60 % 60, rem % 60, frac)
    }

    /// STJ's DateTimeOffset output for a UTC value: fraction trimmed of trailing zeros, "+00:00".
    static func formatTicks(_ t: Int64) -> String {
        let c = civil(t)
        var s = String(format: "%04lld-%02lld-%02lldT%02lld:%02lld:%02lld", c.y, c.m, c.d, c.h, c.mi, c.s)
        if c.frac > 0 {
            var f = String(format: "%07lld", c.frac)
            while f.hasSuffix("0") { f.removeLast() }
            s += "." + f
        }
        return s + "+00:00"
    }

    /// .NET "u" format, as the ledger writes it.
    public static func formatU(_ t: Int64) -> String {
        let c = civil(t)
        return String(format: "%04lld-%02lld-%02lld %02lld:%02lld:%02lldZ", c.y, c.m, c.d, c.h, c.mi, c.s)
    }

    /// STJ's DateTimeOffset reader → UTC ticks, nil where STJ throws. Parity pinned by request-cases.json.
    static func parseDateTimeOffset(_ str: String, localOffsetSeconds: Int? = nil) -> Int64? {
        let b = Array(str.utf8)
        var i = 0
        func num(_ n: Int) -> Int64? {
            guard i + n <= b.count, b[i ..< i + n].allSatisfy({ (48...57).contains($0) }) else { return nil }
            defer { i += n }
            return b[i ..< i + n].reduce(Int64(0)) { $0 * 10 + Int64($1 - 48) }
        }
        func lit(_ c: Character) -> Bool {
            guard i < b.count, b[i] == c.asciiValue! else { return false }
            i += 1; return true
        }
        guard let y = num(4), lit("-"), let mo = num(2), lit("-"), let d = num(2) else { return nil }
        guard (1...9999).contains(y), (1...12).contains(mo) else { return nil }
        let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
        let dim: [Int64] = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        guard (1...dim[Int(mo) - 1]).contains(d) else { return nil }
        var h: Int64 = 0, mi: Int64 = 0, s: Int64 = 0, frac: Int64 = 0
        var offset: Int64? = nil
        if lit("T") {
            guard let hh = num(2), lit(":"), let mm = num(2), hh <= 23, mm <= 59 else { return nil }
            h = hh; mi = mm
            if lit(":") {
                guard let ss = num(2), ss <= 59 else { return nil }
                s = ss
                if lit(".") {
                    var digits = 0
                    while i < b.count, (48...57).contains(b[i]) {
                        if digits < 7 { frac = frac * 10 + Int64(b[i] - 48) }
                        digits += 1; i += 1
                    }
                    guard digits <= 16 else { return nil }
                    for _ in 0 ..< max(0, 7 - digits) { frac *= 10 }
                }
            }
            if lit("Z") {
                offset = 0
            } else if i < b.count, b[i] == 43 || b[i] == 45 {
                let sign: Int64 = b[i] == 45 ? -1 : 1
                i += 1
                guard let oh = num(2) else { return nil }
                var om: Int64 = 0
                if lit(":") { guard let m2 = num(2), m2 <= 59 else { return nil }; om = m2 }
                guard oh * 60 + om <= 14 * 60 else { return nil }
                offset = sign * (oh * 60 + om) * 60
            }
        }
        guard i == b.count else { return nil }
        let local = ((daysFromCivil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s) * ticksPerSecond) + unixEpochTicks + frac
        let off = offset ?? Int64(localOffsetSeconds ?? TimeZone.current.secondsFromGMT())
        let utc = local - off * ticksPerSecond
        return (0...maxTicks).contains(utc) ? utc : nil
    }
}
