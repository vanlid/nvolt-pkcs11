import AVFoundation
import SwiftUI

/// The QR onboarding sheet (`pqvolt mobile link`): the camera scanner, then
/// the confirmation of what the code asks for. Nothing is stored or cloned
/// until "Add" is tapped; the token itself is never shown.
struct OnboardingSheet: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            Group {
                if let link = model.pendingLink {
                    LinkConfirmView(link: link)
                } else {
                    ScanView()
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { model.cancelOnboarding() }
                        .accessibilityIdentifier("cancelLinkButton")
                }
            }
        }
    }
}

/// What the scanned link will do, and the confirm button.
private struct LinkConfirmView: View {
    @Environment(AppModel.self) private var model
    let link: OnboardingLink

    var body: some View {
        List {
            Section("Repository") {
                Text(link.repo)
                    .font(.callout.monospaced())
                    .accessibilityIdentifier("linkRepo")
            }
            if let vaultID = link.vaultID {
                Section {
                    Text(vaultID)
                        .font(.caption.monospaced())
                        .accessibilityIdentifier("linkVaultID")
                } header: {
                    Text("Signed vault")
                } footer: {
                    Text("Adding checks that the repository is this vault and trusts it from then on.")
                }
            }
            Section {
                if link.hasToken {
                    Text("token (hidden) will be stored")
                        .accessibilityIdentifier("linkTokenNotice")
                } else {
                    Text("No token in this code: the token stored on this \(model.device.noun) is kept.")
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("linkNoToken")
                }
            } header: {
                Text("GitHub token")
            } footer: {
                if link.hasToken {
                    Text(model.hasToken ? "It replaces the token stored on this \(model.device.noun) (Keychain, this \(model.device.noun) only)."
                        : "It is kept in the Keychain of this \(model.device.noun) only, like a token saved in Settings.")
                }
            }
            Section {
                Button(link.hasToken ? "Store token and add repo" : "Add repo") {
                    Task { await model.confirmLink() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.isBusy)
                .accessibilityIdentifier("confirmLinkButton")
            }
        }
        .navigationTitle("Add from QR code")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// The camera (or, in UI tests, the fake scanner seam).
private struct ScanView: View {
    @Environment(AppModel.self) private var model
    @State private var access: CameraAccess = .checking

    var body: some View {
        Group {
            if let fake = model.fakeScanResult {
                Button("Deliver test QR code") { model.scanned(fake) }
                    .accessibilityIdentifier("fakeScanDeliver")
            } else {
                switch access {
                case .checking:
                    ProgressView()
                case .granted:
                    QRCameraView { model.scanned($0) }
                        .ignoresSafeArea(edges: .bottom)
                        .overlay(alignment: .bottom) {
                            Text("Point the camera at the QR code from `pqvolt mobile link`.")
                                .padding(8)
                                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
                                .padding()
                        }
                case .denied:
                    ContentUnavailableView("No camera access", systemImage: "camera.fill",
                                           description: Text("Allow the camera for pqvolt in Settings > Privacy & Security > Camera."))
                case .unavailable:
                    ContentUnavailableView("No camera", systemImage: "camera.fill",
                                           description: Text("This device has no camera that can scan."))
                }
            }
        }
        .navigationTitle("Scan QR code")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            guard model.fakeScanResult == nil else { return }
            access = await CameraAccess.request()
        }
    }
}

enum CameraAccess {
    case checking, granted, denied, unavailable

    static func request() async -> CameraAccess {
        guard AVCaptureDevice.default(for: .video) != nil else { return .unavailable }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .granted
        case .notDetermined: return await AVCaptureDevice.requestAccess(for: .video) ? .granted : .denied
        default: return .denied
        }
    }
}

/// Camera preview that reports the first QR code it reads
/// (AVCaptureMetadataOutput, `.qr` only; no third-party code).
struct QRCameraView: UIViewControllerRepresentable {
    let onCode: @MainActor (String) -> Void

    func makeUIViewController(context: Context) -> QRScannerController {
        QRScannerController(onCode: onCode)
    }

    func updateUIViewController(_ controller: QRScannerController, context: Context) {}
}

final class QRScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let onCode: @MainActor (String) -> Void
    private let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "com.vanlid.nvolt.qr")
    private var preview: AVCaptureVideoPreviewLayer?
    private var delivered = false
    /// Keeps the preview upright when the iPad rotates (the iPhone app is
    /// portrait only): the system's angle for a horizon-level preview.
    private var rotation: AVCaptureDevice.RotationCoordinator?
    private var rotationObservation: NSKeyValueObservation?

    init(onCode: @escaping @MainActor (String) -> Void) {
        self.onCode = onCode
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input)
        else { return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        // Delegate on the main queue: the callback hops nowhere.
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer
        let coordinator = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: layer)
        rotation = coordinator
        layer.connection?.videoRotationAngle = coordinator.videoRotationAngleForHorizonLevelPreview
        let weakLayer = UncheckedSendable(WeakBox(layer))
        rotationObservation = coordinator.observe(\.videoRotationAngleForHorizonLevelPreview, options: [.new]) { c, _ in
            let angle = c.videoRotationAngleForHorizonLevelPreview
            DispatchQueue.main.async {
                if let conn = weakLayer.value.value?.connection, conn.isVideoRotationAngleSupported(angle) {
                    conn.videoRotationAngle = angle
                }
            }
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        let s = UncheckedSendable(session)
        // startRunning blocks: never on the main thread.
        sessionQueue.async { if !s.value.isRunning { s.value.startRunning() } }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let s = UncheckedSendable(session)
        sessionQueue.async { if s.value.isRunning { s.value.stopRunning() } }
    }

    nonisolated func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
                                    from connection: AVCaptureConnection) {
        let found = objects.lazy.compactMap({ $0 as? AVMetadataMachineReadableCodeObject })
            .first(where: { $0.type == .qr })?.stringValue
        // Delivered on the main queue (setMetadataObjectsDelegate above).
        MainActor.assumeIsolated {
            guard !delivered, let code = found else { return }
            // Never logged: it may carry a token.
            delivered = true
            let s = UncheckedSendable(session)
            sessionQueue.async { s.value.stopRunning() }
            onCode(code)
        }
    }
}

/// A weak reference (the rotation observer must not keep the preview alive).
final class WeakBox<T: AnyObject> {
    weak var value: T?
    init(_ value: T) { self.value = value }
}
