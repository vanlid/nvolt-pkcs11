import SwiftUI

/// The trust sheet of a signed vault (25.4): the vault ID (20-character short
/// form large, the full ID small) and the members with their signing keys,
/// so the user can compare them with `pqvolt vault show` on a computer they
/// trust before this device uses the vault. Nothing is pinned before "Trust
/// this vault". Read-only (from the repo screen's vault line, once trusted)
/// it is the vault's info view, with Close and "Forget trust for this vault".
struct VaultTrustSheet: View {
    let trust: PendingTrust
    let onTrust: () -> Void
    let onCancel: () -> Void
    let onForget: () -> Void
    @State private var confirmForget = false

    static let help = "Compare the vault ID with 'pqvolt vault show' on a computer you trust, or scan the vault's QR code."

    static func title(_ status: VaultStatus) -> String {
        status.switched ? "This vault switched to signed changes" : "Signed vault"
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Vault ID") {
                    Text(trust.status.short)
                        .font(.title2.monospaced().bold())
                        .textSelection(.enabled)
                        .accessibilityIdentifier("vaultShortID")
                    Text(trust.status.vaultID)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("vaultFullID")
                }
                Section("Members") {
                    if trust.status.members.isEmpty {
                        Text("None").foregroundStyle(.secondary)
                    }
                    ForEach(trust.status.members) { m in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(m.id).font(.body.monospaced())
                            Text(m.line).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("member-\(m.id)")
                    }
                }
                Section {
                    Text(Self.help).font(.callout).accessibilityIdentifier("trustHelp")
                }
                Section {
                    VStack(spacing: 12) {
                        if trust.readOnly {
                            Button(action: onCancel) {
                                Text("Close").frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .accessibilityIdentifier("closeTrustButton")
                            Button(role: .destructive) {
                                confirmForget = true
                            } label: {
                                Text("Forget trust for this vault").frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .accessibilityIdentifier("forgetTrustButton")
                        } else {
                            Button(action: onTrust) {
                                Text("Trust this vault").frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .accessibilityIdentifier("trustVaultButton")
                            Button(action: onCancel) {
                                Text("Cancel").frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .accessibilityIdentifier("cancelTrustButton")
                        }
                    }
                    .listRowBackground(Color.clear)
                }
            }
            .navigationTitle(Self.title(trust.status))
            .navigationBarTitleDisplayMode(.inline)
            .confirmationDialog(ForgetTrustText.confirmation, isPresented: $confirmForget, titleVisibility: .visible) {
                Button("Forget trust", role: .destructive, action: onForget)
                    .accessibilityIdentifier("forgetTrustConfirmButton")
            }
        }
        .presentationDetents([.medium, .large])
        .interactiveDismissDisabled(!trust.readOnly)
    }
}

/// Forget trust (the app's `pqvolt vault forget-trust`), in plain words (the same on Android).
enum ForgetTrustText {
    static let confirmation = "Forget this vault's ID? Only do this when the vault was deliberately re-created at the same "
        + "address. Afterwards the app shows the vault ID again and asks before using the vault."
}
