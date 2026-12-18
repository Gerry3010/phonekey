import PhoneKeyCore
import SwiftUI
import UIKit

/// Moving passkeys to Passbubble (docs/protocol.md §10 "Exportable passkeys
/// and moving to Passbubble"): the setting for exportable passkeys, their
/// export through the share sheet, and the steps for the passkeys in the
/// Secure Enclave, which can never be exported.
struct PasskeyMoveView: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var store: KeychainCredentialStore
    @State private var picked = Set<Data>()
    @State private var sharing: ExportFile?
    /// The file the sheet shows; the binding is cleared before onDismiss runs.
    @State private var shown: ExportFile?
    @State private var moving: StoredCredential?
    @State private var failure: String?

    /// Exportable passkeys, by site.
    private var exportable: [StoredCredential] {
        store.all.filter(\.exportable).sorted { ($0.rpId, $0.created) < ($1.rpId, $1.created) }
    }

    /// Passkeys in the Secure Enclave that a password manager could take over:
    /// discoverable, not OpenSSH, not LUKS (§10).
    private var inEnclave: [(rpId: String, credentials: [StoredCredential])] {
        let movable = store.all.filter {
            !$0.exportable && $0.discoverable && !$0.rpId.hasPrefix("ssh:") && $0.hmacSecret == nil
        }
        return Dictionary(grouping: movable, by: \.rpId)
            .map { (rpId: $0.key, credentials: $0.value) }
            .sorted { $0.rpId < $1.rpId }
    }

    var body: some View {
        List {
            Section {
                Toggle("New passkeys are exportable", isOn: $model.exportablePasskeys)
            } footer: {
                Text("Off by default. An exportable passkey can move to Passbubble: its key is encrypted to the "
                    + "Secure Enclave and needs Touch ID like any other, but it can be exported, so anyone with "
                    + "the file can sign in as you. OpenSSH and LUKS keys always stay in the Secure Enclave. "
                    + "Passkeys that exist keep how they are.")
            }

            Section {
                if exportable.isEmpty {
                    Text("No exportable passkeys yet.").foregroundColor(.secondary)
                }
                ForEach(exportable) { credential in
                    Button {
                        if picked.contains(credential.id) { picked.remove(credential.id) } else { picked.insert(credential.id) }
                    } label: {
                        HStack {
                            Image(systemName: picked.contains(credential.id) ? "checkmark.circle.fill" : "circle")
                                .foregroundColor(.accentColor)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(credential.rpId).foregroundColor(.primary)
                                Text(credential.accountLabel).font(.caption).foregroundColor(.secondary)
                            }
                        }
                    }
                }
                if !exportable.isEmpty {
                    Button {
                        export()
                    } label: {
                        Label(picked.isEmpty ? "Export to Passbubble…" : "Export \(picked.count) to Passbubble…",
                              systemImage: "square.and.arrow.up")
                    }
                    .disabled(picked.isEmpty)
                }
            } header: {
                Text("Exportable passkeys")
            } footer: {
                Text("Makes a Bitwarden file that Passbubble imports, and opens the share sheet (AirDrop, Files, "
                    + "Passbubble). The file holds the private keys in plain text: import it right away and "
                    + "delete it. From a computer: phonekey passkeys export | pwmgr import --format bitwarden /dev/stdin")
            }

            if !inEnclave.isEmpty {
                // The steps first, then the sites.
                Section {
                    Text("These keys can never leave the phone. To move one: sign in at the site with PhoneKey, "
                        + "add a passkey from Passbubble in the site's security settings, check that it works, "
                        + "then tap Moved to delete the PhoneKey passkey.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                } header: {
                    Text("In the Secure Enclave")
                }
                ForEach(inEnclave, id: \.rpId) { site in
                    Section {
                        ForEach(site.credentials) { credential in
                            HStack {
                                Text(credential.accountLabel)
                                Spacer()
                                Button("Moved…") { moving = credential }
                                    .buttonStyle(.bordered)
                            }
                        }
                    } header: {
                        Text(site.rpId)
                    }
                }
            }
            if let failure {
                Section {
                    Label(failure, systemImage: "exclamationmark.triangle").foregroundColor(.red)
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Move to Passbubble")
        .onAppear { picked = Set(exportable.map(\.id)) }
        .sheet(item: $sharing, onDismiss: { shown?.delete(); shown = nil }) { file in
            ShareSheet(file: file)
        }
        .alert("Delete this passkey from PhoneKey?", isPresented: Binding(
            get: { moving != nil }, set: { if !$0 { moving = nil } }
        ), presenting: moving) { credential in
            // Data from `presenting:`, not from the state the binding clears (iOS 15).
            Button("Delete", role: .destructive) { store.delete([credential]) }
            Button("Cancel", role: .cancel) {}
        } message: { credential in
            Text("Only if \(credential.rpId) already has your Passbubble passkey for \(credential.accountLabel). "
                + "Deleting is final.")
        }
    }

    private func export() {
        let chosen = exportable.filter { picked.contains($0.id) }
        Task {
            guard let touchID = await model.touchIDForExport(
                chosen.count == 1 ? "Export 1 passkey" : "Export \(chosen.count) passkeys")
            else { return }
            defer { touchID.invalidate() }
            do {
                let data = try await model.exportFile(of: chosen, touchID: touchID)
                let file = try ExportFile.write(data)
                shown = file
                sharing = file
                failure = nil
            } catch {
                failure = "The passkeys could not be exported."
            }
        }
    }
}

/// The export in the app's temporary folder, with complete file protection;
/// deleted as soon as the share sheet closes.
struct ExportFile: Identifiable {
    let url: URL
    var id: URL { url }

    static func write(_ data: Data) throws -> ExportFile {
        let day = ISO8601DateFormatter.string(from: Date(), timeZone: .current, formatOptions: [.withFullDate])
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("phonekey-passkeys-\(day).json")
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        return ExportFile(url: url)
    }

    func delete() {
        try? FileManager.default.removeItem(at: url)
    }

    /// Exports left behind (the app was killed while sharing).
    static func removeLeftovers() {
        let folder = FileManager.default.temporaryDirectory
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        for name in names where name.hasPrefix("phonekey-passkeys-") {
            try? FileManager.default.removeItem(at: folder.appendingPathComponent(name))
        }
    }
}

/// UIActivityViewController for the export file.
private struct ShareSheet: UIViewControllerRepresentable {
    let file: ExportFile

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: [file.url], applicationActivities: nil)
        controller.completionWithItemsHandler = { _, _, _, _ in file.delete() }
        return controller
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
