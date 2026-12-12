import SwiftUI

/// This device's machine QR and machine code in one repo (25.3): another
/// device's "Approve by scan" (or `pqvolt machine grant`, compared by eye)
/// checks it before granting this device. The code comes from the device's
/// own keys (Go OwnMachine, one Face ID to read the ML-KEM key), never from
/// the repo. Nothing secret: the QR holds the machine ID and the code only.
struct MachineQRView: View {
    @Environment(AppModel.self) private var model
    let repo: String

    var body: some View {
        List {
            if let own = model.ownMachines[repo] {
                Section {
                    HStack {
                        Spacer()
                        Group {
                            if let image = RepoQRView.image(own.link) {
                                Image(uiImage: image)
                                    .interpolation(.none)
                                    .resizable()
                                    .scaledToFit()
                                    .padding(12)
                                    .background(Color.white)
                            } else {
                                Text("The QR code could not be drawn.")
                            }
                        }
                        .frame(width: 240, height: 240)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("Machine QR code")
                        .accessibilityIdentifier("machineQRCode")
                        Spacer()
                    }
                    Text("Machine: \(own.id)").font(.caption).textSelection(.enabled)
                } footer: {
                    Text("To grant this \(model.device.noun), another device scans this QR (pqvolt app: Grant screen > "
                         + "Approve by scan), or compares the code by eye (`pqvolt machine grant` prints it and asks). "
                         + "It covers this \(model.device.noun)'s public keys (in a signed vault its signing key too); "
                         + "nothing secret is in it.")
                }
                Section("Machine code") {
                    Text(own.code)
                        .font(.title2.monospaced().bold())
                        .textSelection(.enabled)
                        .accessibilityIdentifier("ownMachineCode")
                    if !own.tags.isEmpty {
                        Text("Protection: \(formatTags(own.tags))").font(.callout)
                            .accessibilityIdentifier("ownProtectionTags")
                    }
                }
                if !own.signingFP.isEmpty {
                    Section {
                        Text(own.signingFP)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                            .accessibilityIdentifier("ownSigningFP")
                    } header: {
                        Text("Signing key")
                    } footer: {
                        Text("Signed vault: the machine code above covers this signing key; a member who vouches for this "
                             + "\(model.device.noun) compares the code.")
                    }
                }
                if let warning = warning(own) {
                    Section {
                        Label(warning, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .accessibilityIdentifier("ownMachineWarning")
                    }
                }
            } else {
                Section {
                    Text("Reading this \(model.device.noun)'s keys (Face ID)…").foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("This \(model.device.noun)'s code")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.loadOwnMachine(repo) }
    }

    private func warning(_ own: OwnMachine) -> String? {
        if !own.inVault {
            return "This \(model.device.noun) is not in the repo's machine list (removed, or not synced yet): there is nothing to grant."
        }
        // Signed vaults (review 25.4 D-M3): Go's signing state; anything but "ok" means nobody may vouch.
        if let w = own.signingWarning { return w }
        if !own.recordMatches {
            return "The repo's record for \(own.id) does not match this \(model.device.noun)'s keys (its code: "
                + "\(own.vaultCode.isEmpty ? "none" : own.vaultCode)). Someone changed it: do not let anyone grant it. "
                + "Remove the record and join again."
        }
        return nil
    }
}
