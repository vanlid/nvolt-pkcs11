import SwiftUI

/// Where a device shows its machine code, for the approval's instructions.
enum MachineCodeText {
    static let sources = "the pqvolt app: repo screen > This device's code; a computer: `pqvolt machine show --qr`"
}

/// Approving one machine (25.3): its machine code from the vault record, then
/// Scan device QR (camera) or Codes match (compared by eye with what the
/// device shows). A matching scan offers Grant; a mismatch only Close. While
/// `machineScanning` the sheet shows the camera instead.
struct ApproveSheet: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            Group {
                if model.machineScanning {
                    MachineScanView()
                } else if let a = model.approval {
                    content(a)
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(model.machineScanning && model.approval != nil ? "Back" : "Cancel") {
                        if model.machineScanning && model.approval != nil {
                            model.cancelMachineScan()
                        } else {
                            model.cancelApprove()
                        }
                    }
                    .accessibilityIdentifier("cancelApproveButton")
                }
            }
        }
    }

    @ViewBuilder
    private func content(_ a: Approval) -> some View {
        List {
            Section("Machine code in the vault") {
                Text(a.code.isEmpty ? "(none: its keys do not decode)" : a.code)
                    .font(.title2.monospaced().bold())
                    .textSelection(.enabled)
                    .accessibilityIdentifier("approveCode")
            }
            Section {
                switch a.result {
                case .unchecked:
                    Text("Check it against the device before you grant: scan its machine QR, or compare the code it "
                         + "shows (\(MachineCodeText.sources)). Anyone who can push to the repo can add a machine "
                         + "record; the code ties it to the device in front of you.")
                        .accessibilityIdentifier("approveHint")
                case .match:
                    Label("Match: the scanned code equals the vault's record.", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                        .accessibilityIdentifier("approveMatch")
                case .mismatch(let why):
                    Label(why, systemImage: "xmark.octagon.fill")
                        .foregroundStyle(.red)
                        .accessibilityIdentifier("approveMismatch")
                }
            }
            Section {
                VStack(spacing: 12) {
                    switch a.result {
                    case .match:
                        Button { Task { await model.confirmApprove() } } label: {
                            Text("Grant").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("approveGrantButton")
                    case .unchecked where !a.code.isEmpty:
                        Button { model.approveByScan(a.ref, machineID: a.machineID) } label: {
                            Label("Scan device QR", systemImage: "qrcode.viewfinder").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("approveScanButton")
                        Button { Task { await model.confirmApprove() } } label: {
                            Text("Codes match, grant").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("approveByEyeButton")
                    default:
                        Button { model.cancelApprove() } label: {
                            Text("Close").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("approveCloseButton")
                    }
                }
                .disabled(model.isBusy)
                .listRowBackground(Color.clear)
            }
        }
        .navigationTitle("Grant \(a.machineID)?")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// The camera for a machine QR (or, in UI tests, the fake scanner seam).
private struct MachineScanView: View {
    @Environment(AppModel.self) private var model
    @State private var access: CameraAccess = .checking

    var body: some View {
        Group {
            if let fake = model.fakeScanResult {
                Button("Deliver test QR code") { model.machineScanned(fake) }
                    .accessibilityIdentifier("fakeMachineScanDeliver")
            } else {
                switch access {
                case .checking:
                    ProgressView()
                case .granted:
                    QRCameraView { model.machineScanned($0) }
                        .ignoresSafeArea(edges: .bottom)
                        .overlay(alignment: .bottom) {
                            Text("Point the camera at the device's machine QR (its pqvolt app, or `pqvolt machine show --qr`).")
                                .padding(8)
                                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
                                .padding()
                        }
                case .denied:
                    ContentUnavailableView("No camera access", systemImage: "camera.fill",
                                           description: Text("Allow the camera for pqvolt in Settings > Privacy & Security > Camera, or compare the code by eye."))
                case .unavailable:
                    ContentUnavailableView("No camera", systemImage: "camera.fill",
                                           description: Text("This device has no camera that can scan: compare the code by eye."))
                }
            }
        }
        .navigationTitle("Scan machine QR")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            guard model.fakeScanResult == nil else { return }
            access = await CameraAccess.request()
        }
    }
}
