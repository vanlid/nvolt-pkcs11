import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// One secret: reveal (Face ID when locked), copy, edit, delete; or, with
/// `key` nil, add a new one. Edits stay local until Push. Edit (shown only
/// while the value is revealed) copies the value into "New value"; that
/// draft is dropped with the value (Hide, 30 s, Lock, background, leaving).
struct SecretView: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef
    let key: String?

    @State private var newKey = ""
    @State private var draft = ""
    @State private var confirmDelete = false

    /// The revealed value hides itself after this long (ruling R14). Debug
    /// builds take `-uiTestRevealSeconds <n>` so the UI test of the auto-hide
    /// (and of the Edit draft it drops) does not wait 30 s.
    static var revealSeconds: Int {
        #if DEBUG
        let override = UserDefaults.standard.integer(forKey: "uiTestRevealSeconds")
        if override > 0 { return override }
        #endif
        return 30
    }
    /// Copied values expire from the pasteboard after this long. Debug
    /// builds take `-uiTestClipboardSeconds <n>` so the UI test of the
    /// expiry does not wait a minute (rc2 item 27 G).
    static var clipboardSeconds: TimeInterval {
        #if DEBUG
        let override = UserDefaults.standard.double(forKey: "uiTestClipboardSeconds")
        if override > 0 { return override }
        #endif
        return 60
    }

    /// The draft holds what Edit copied from this screen's revealed value.
    private var editFilled: Bool {
        guard let f = model.editFill else { return false }
        return f.ref == ref && f.key == key
    }

    private var revealed: String? {
        guard let r = model.revealed, r.ref == ref, r.key == key else { return nil }
        return r.value
    }

    var body: some View {
        Form {
            Section { LockRow(ref: ref) }
            if let key {
                Section(key) { valueSection(key) }
            } else {
                Section("New secret") {
                    TextField("KEY_NAME", text: $newKey)
                        .font(.body.monospaced())
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("newKeyField")
                }
            }
            Section {
                // A secret value (shown while typed, multi-line on purpose):
                // no autocorrect, spelling or QuickType learning, no
                // capitalization, no AutoFill content type (.password would
                // bring the iCloud Keychain "save password" prompt), no Writing
                // Tools. asciiCapable keeps language keyboards with their
                // predictions away; non-ASCII values can still be pasted.
                // scripts/check-secret-fields.sh checks these stay.
                TextField(key == nil ? "Value" : "New value", text: $draft, axis: .vertical)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                    .keyboardType(.asciiCapable)
                    .textContentType(nil)
                    .writingToolsBehavior(.disabled)
                    .privacySensitive()
                    .accessibilityIdentifier("valueField")
                Button("Save") { save() }
                    .disabled(draft.isEmpty || (key ?? newKey).trimmingCharacters(in: .whitespaces).isEmpty
                        || model.isBusy)
                    .accessibilityIdentifier("saveButton")
            } header: {
                Text(key == nil ? "Value" : "Change value")
            } footer: {
                if editFilled {
                    Text("Saved on this \(model.device.noun) only; Push (top right) publishes it. "
                         + "The edited value is cleared when the revealed value hides.")
                } else {
                    Text("Saved on this \(model.device.noun) only; Push (top right) publishes it.")
                }
            }
            if let key {
                Section {
                    Button("Delete \(key)", role: .destructive) { confirmDelete = true }
                        .accessibilityIdentifier("deleteButton")
                }
            }
        }
        .navigationTitle(key ?? "Add secret")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("Delete \(key ?? "")? Push publishes the deletion.", isPresented: $confirmDelete,
                            titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                if let key { Task { await model.delete(ref, key: key) } }
            }
        }
        // Background drops typed drafts too.
        .onChange(of: model.privacyEpoch) { draft = "" }
        // A draft filled by Edit holds the vault value: it goes when the
        // value goes (Hide, 30 s, Lock, Save), not only on background.
        .onChange(of: model.editFill) { old, new in
            if old != nil && new == nil { draft = "" }
        }
        // Auto-hide the revealed value.
        .task(id: revealed) {
            guard revealed != nil else { return }
            try? await Task.sleep(for: .seconds(Self.revealSeconds))
            if !Task.isCancelled { model.hide() }
        }
    }

    @ViewBuilder
    private func valueSection(_ key: String) -> some View {
        if let value = revealed {
            Text(value)
                .font(.body.monospaced())
                // No .textSelection: system Copy would put the secret on the
                // general pasteboard without localOnly/expiry. Copy below is
                // the only copy path.
                .privacySensitive()
                .accessibilityIdentifier("secretValue")
            HStack {
                Button("Copy") { copy(value) }
                    .accessibilityIdentifier("copyButton")
                // Into "New value" (a secret field with every protection);
                // that draft is dropped when this value hides.
                Button("Edit") {
                    if let v = model.edit(ref, key: key) { draft = v }
                }
                .accessibilityIdentifier("editButton")
                Spacer()
                Button("Hide") { model.hide() }
                    .accessibilityIdentifier("hideButton")
            }
            .buttonStyle(.bordered)
            Text("Hidden again in \(Self.revealSeconds) s.").font(.caption).foregroundStyle(.secondary)
        } else {
            Button("Reveal") { Task { await model.reveal(ref, key: key) } }
                .disabled(model.isBusy)
                .accessibilityIdentifier("revealButton")
        }
    }

    private func save() {
        let k = (key ?? newKey).trimmingCharacters(in: .whitespaces)
        let v = draft
        Task {
            // Adding: the model returns to the key list on success.
            if await model.save(ref, key: k, value: v) { draft = "" }
        }
    }

    /// This device only (no Handoff / Universal Clipboard), expires.
    private func copy(_ value: String) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(Self.clipboardSeconds)])
        model.message = UIMessage(text: "Copied. The clipboard clears in \(Int(Self.clipboardSeconds)) s.", kind: .info)
    }
}
