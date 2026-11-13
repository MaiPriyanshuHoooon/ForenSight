import CryptoKit
import LicenseCore
import LocalAuthentication
import Security
import SwiftUI
import UniformTypeIdentifiers

// Offline issuer: no networking code, no logging, no pasteboard. The seed lives only in the Keychain
// (this device only, Face ID), is read for one signature, and is never displayed.

@main
struct IssuerApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

enum KeyStore {
    static let service = "forensight.issuer.signing"
    static let pubKeyDefault = "signing-public-key"

    static var publicKey: Data? { UserDefaults.standard.data(forKey: pubKeyDefault) }

    static func save(_ keys: SigningKeys) throws {
        delete()
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryAny, &err)
        else { throw LicenseErrorText("Could not create the Face ID access control.") }
        let status = SecItemAdd([
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: "licence",
            kSecAttrSynchronizable: false, kSecAttrAccessControl: ac, kSecValueData: keys.seed + keys.contentKey,
        ] as CFDictionary, nil)
        guard status == errSecSuccess else { throw LicenseErrorText("Keychain refused the key (status \(status)). Is Face ID set up?") }
        UserDefaults.standard.set(keys.publicKey, forKey: pubKeyDefault)
    }

    static func load() async throws -> SigningKeys {
        let ctx = LAContext()
        try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Sign a ForenSight licence")
        var out: CFTypeRef?
        let status = SecItemCopyMatching([
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: "licence",
            kSecReturnData: true, kSecUseAuthenticationContext: ctx,
        ] as CFDictionary, &out)
        guard status == errSecSuccess, let d = out as? Data, d.count == 64
        else { throw LicenseErrorText("The signing key could not be read (status \(status)).") }
        return try SigningKeys(seed: d.prefix(32), contentKey: d.suffix(32))
    }

    static func delete() {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service] as CFDictionary)
        UserDefaults.standard.removeObject(forKey: pubKeyDefault)
    }
}

struct LicenseErrorText: LocalizedError {
    let text: String
    init(_ t: String) { text = t }
    var errorDescription: String? { text }
}

enum Ledger {
    static var url: URL { URL.documentsDirectory.appending(path: "issuance-ledger.csv") }
    static var rowCount: Int { ((try? String(contentsOf: url, encoding: .utf8)) ?? "").split(separator: "\n").count - 1 }

    // Append-only, as IssuanceLedger.Append: an existing row is never rewritten.
    static func append(_ row: String) throws {
        if !FileManager.default.fileExists(atPath: url.path) {
            try Data((LicenseCore.ledgerHeader + "\n").utf8).write(to: url)
        }
        let h = try FileHandle(forWritingTo: url)
        defer { try? h.close() }
        try h.seekToEnd()
        try h.write(contentsOf: Data((row + "\n").utf8))
    }
}

struct ContentView: View {
    @State private var publicKey = KeyStore.publicKey
    @State private var importing = false
    @State private var pendingDelete: URL?
    @State private var choosingRequest = false
    @State private var request: LicenseRequest?
    @State private var licensee = ""
    @State private var tier = "LAB"
    @State private var daysText = "365"
    @State private var confirming = false
    @State private var confirmingRemove = false
    @State private var issuedURL: URL?
    @State private var ledgerCount = Ledger.rowCount
    @State private var message: String?

    private var days: Int? { Int(daysText).flatMap { (1 ... 3650).contains($0) ? $0 : nil } }
    private var expiry: Date? { days.map { Date().addingTimeInterval(Double($0) * 86400) } }
    private var licenseeProblem: String? { LicenseCore.licenseeProblem(licensee) }

    var body: some View {
        NavigationStack {
            Form {
                if let pk = publicKey { keySection(pk) } else { importSection }
                if publicKey != nil { requestSection }
                if let r = request, publicKey != nil { issueSection(r) }
                if let u = issuedURL { resultSection(u) }
                ledgerSection
            }
            .navigationTitle("Licence Issuer")
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json, .data, .item]) { importKey($0) }
        .alert("Delete the provisioning file?", isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { releasePending() } })) {
            Button("Delete file", role: .destructive) { deleteSource() }
            Button("Keep it", role: .cancel) { releasePending() }
        } message: {
            Text("The key is now in this iPhone's Keychain (this device only, Face ID). If the file was in iCloud Drive, also empty Files ▸ Recently Deleted — and treat the key as having been in iCloud.")
        }
        .alert(message ?? "", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {}
    }

    private func keySection(_ pk: Data) -> some View {
        Section {
            LabeledContent("Public key SHA-256", value: SHA256.hash(data: pk).map { String(format: "%02x", $0) }.joined().prefix(16) + "…")
                .font(.footnote.monospacedDigit())
            Button("Remove signing key", role: .destructive) { confirmingRemove = true }
                .confirmationDialog("Remove the signing key from this iPhone?", isPresented: $confirmingRemove, titleVisibility: .visible) {
                    Button("Remove", role: .destructive) { KeyStore.delete(); publicKey = nil; request = nil }
                }
        } header: { Text("Signing key") } footer: {
            Text("Compare with `shasum -a 256 license-pubkey.bin` from the ceremony output on the Mac.")
        }
    }

    private var importSection: some View {
        Section {
            Button("Import dev-provisioning.json…") { importing = true }
        } header: { Text("Signing key") } footer: {
            Text("One-time import from Files. The seed goes into the Keychain (this device only, never synced or migrated) behind Face ID.")
        }
    }

    private var requestSection: some View {
        Section("Customer request") {
            Button(request == nil ? "Choose request file…" : "Choose a different request…") { choosingRequest = true }
                .fileImporter(isPresented: $choosingRequest, allowedContentTypes: [.json, .data, .item]) { loadRequest($0) }
            if let r = request {
                LabeledContent("Fingerprint", value: r.fingerprint).font(.footnote.monospaced())
                LabeledContent("Medium (CLAIMED, unverified)", value: r.medium)
                LabeledContent("Customer host OS", value: r.hostOs)
                LabeledContent("Tool version", value: r.toolVersion)
                LabeledContent("Request written", value: LicenseCore.formatU(r.requestedUtcTicks))
            }
        }
    }

    private func issueSection(_ r: LicenseRequest) -> some View {
        Section {
            TextField("Licensee (customer name)", text: $licensee)
                .textInputAutocapitalization(.words).autocorrectionDisabled()
            Picker("Tier", selection: $tier) { ForEach(LicenseCore.tiers, id: \.self) { Text($0) } }
                .pickerStyle(.segmented)
            LabeledContent("Validity (days)") {
                TextField("365", text: $daysText).keyboardType(.numberPad).multilineTextAlignment(.trailing)
            }
            if let e = expiry { LabeledContent("Expires", value: e.formatted(date: .long, time: .shortened)) }
            Button("Sign licence…") { confirming = true }
                .disabled(days == nil || licenseeProblem != nil)
                .confirmationDialog("Sign this licence?", isPresented: $confirming, titleVisibility: .visible) {
                    Button("Sign with Face ID") { Task { await sign(r) } }
                } message: {
                    Text("\(licensee) · \(tier) · \(days ?? 0) day(s)\nMedium (claimed): \(r.medium)\n\nThere is no revocation. A wrong tier or expiry keeps working until it expires.")
                }
        } header: { Text("Issue") } footer: {
            if !licensee.isEmpty, let p = licenseeProblem { Text(p).foregroundStyle(.red) }
            else if days == nil { Text("Validity must be 1–3650 days.").foregroundStyle(.red) }
            else { Text("Tier, expiry and licensee come only from here — never from the request file.") }
        }
    }

    private func resultSection(_ u: URL) -> some View {
        Section {
            ShareLink(item: u) { Label("Send license.forensight", systemImage: "square.and.arrow.up") }
        } header: { Text("Signed") } footer: {
            Text("The customer names it license.forensight and puts it in the ForenSight folder on the SAME drive the request came from — beside the OS folders, never inside one.")
        }
    }

    private var ledgerSection: some View {
        Section {
            LabeledContent("Issuances recorded", value: "\(max(ledgerCount, 0))")
            if FileManager.default.fileExists(atPath: Ledger.url.path) {
                ShareLink(item: Ledger.url) { Label("Export ledger CSV", systemImage: "tablecells") }
            }
        } header: { Text("Issuance ledger") } footer: {
            Text("Same columns as the CLI's issuance-ledger.csv. AirDrop it to the Mac and append its rows to the signing station's ledger.")
        }
    }

    // MARK: actions

    private func importKey(_ result: Result<URL, Error>) {
        guard case let .success(url) = result else { return }
        let scoped = url.startAccessingSecurityScopedResource()
        do {
            try KeyStore.save(SigningKeys.fromProvisioningJSON(Data(contentsOf: url)))
            publicKey = KeyStore.publicKey
            pendingDelete = url // scope held until the delete decision
        } catch {
            if scoped { url.stopAccessingSecurityScopedResource() }
            message = "Import failed: \(error.localizedDescription)"
        }
    }

    private func deleteSource() {
        guard let url = pendingDelete else { return }
        do { try FileManager.default.removeItem(at: url) } catch { message = "Could not delete the file — delete it in Files: \(error.localizedDescription)" }
        releasePending()
    }

    private func releasePending() {
        pendingDelete?.stopAccessingSecurityScopedResource()
        pendingDelete = nil
    }

    private func loadRequest(_ result: Result<URL, Error>) {
        guard case let .success(url) = result else { return }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        issuedURL = nil
        guard let data = try? Data(contentsOf: url) else { message = "The request file could not be read."; return }
        switch LicenseCore.parseRequest(data) {
        case let .success(r): request = r
        case let .failure(e):
            request = nil
            message = "Refusing to issue — the request file is not valid: \(e.description)\n\nNothing was signed. Ask the customer to re-run 'license request' from the medium the tool will live on."
        }
    }

    @MainActor private func sign(_ r: LicenseRequest) async {
        guard let days, let pk = publicKey else { return }
        do {
            let issued = try LicenseCore.issue(keys: try await KeyStore.load(), fingerprint: r.fingerprint, tier: tier,
                                               licensee: licensee, days: days, issuedTicks: LicenseCore.ticks(from: Date()))
            guard LicenseCore.verifiedPayload(fileJSON: issued.fileJSON, publicKey: pk) == issued.payload
            else { throw LicenseErrorText("Self-check failed: the new licence does not verify. Nothing was written.") }

            let dir = URL.temporaryDirectory.appending(path: UUID().uuidString)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let out = dir.appending(path: "license.forensight")
            try Data(issued.fileJSON.utf8).write(to: out, options: .completeFileProtection)
            issuedURL = out

            // Ledger after the licence exists, as the CLI does.
            let row = LicenseCore.ledgerRow(issuedTicks: issued.issuedTicks, licensee: licensee, tier: tier, fingerprint: r.fingerprint,
                                            medium: r.medium, expiryTicks: issued.expiryTicks, toolVersion: r.toolVersion)
            do {
                try Ledger.append(row)
                ledgerCount = Ledger.rowCount
            } catch {
                message = "WARNING — the licence WAS signed, but the ledger row could NOT be written. Record this by hand before sending:\n\(row)"
            }
        } catch {
            message = "Not signed: \(error.localizedDescription)"
        }
    }
}
