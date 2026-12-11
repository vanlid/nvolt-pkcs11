import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// Show QR: the repo's onboarding link as a QR code, for the pqvolt app on
/// another device (Add repo > Scan QR). The same link as `pqvolt mobile
/// link`, built by Go. Repo only unless "Include this device's token" is
/// turned on (after a fresh Face ID); that toggle is off every time the screen opens and whenever
/// the app leaves the foreground. While the token is in the code, the code
/// is kept out of screenshots and screen recordings where iOS allows it, and
/// the app switcher shows the privacy cover as on every screen.
struct RepoQRView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.isSceneCaptured) private var sceneCaptured
    let repo: String

    /// The CLI's warning (`pqvolt mobile link --with-token`), for a token
    /// that now leaves this device.
    static func tokenWarning(_ noun: String) -> String {
        "WARNING: this QR code contains this \(noun)'s secret GitHub token. Anyone who photographs it "
            + "(or this screen) gets access to the repo. Scan it only with your own device. The other device "
            + "keeps using this token for Sync and Push, so both devices then share it: revoking it on GitHub "
            + "cuts off both. Best is a token made for each device (fine-grained, this repo only, Contents "
            + "read/write). If someone else may have seen the code, revoke the token on GitHub and set a new one."
    }

    /// What the code area shows (review 25.4 D-L6: a token QR is never
    /// drawn where the app cannot keep it out of screenshots).
    enum CodeState: Equatable {
        /// Repo only: drawn plainly.
        case plain
        /// With the token, inside the screenshot-hidden layer.
        case hidden
        /// With the token while the screen is recorded or mirrored: not drawn.
        case refusedCaptured
        /// With the token, but the screenshot-hiding layer is not available on
        /// this iOS version: not drawn (a visible message instead).
        case refusedNoHiding
    }

    static func codeState(withToken: Bool, captured: Bool, hidingAvailable: Bool) -> CodeState {
        guard withToken else { return .plain }
        if captured { return .refusedCaptured }
        return hidingAvailable ? .hidden : .refusedNoHiding
    }

    static let noHidingText = "This iOS version does not let pqvolt keep the code out of screenshots, so the code with "
        + "the token is not shown. Turn the token off for the repo-only code, or give the other device its own token."

    var body: some View {
        let link = Result { try model.repoLink(repo) }
        let url = model.repos.first(where: { $0.id == repo })?.url ?? repo
        List {
            Section {
                switch link {
                case .success(let text):
                    code(text)
                case .failure(let error):
                    Text(error.localizedDescription).accessibilityIdentifier("repoQRError")
                }
                Text("Repo: \(url)").font(.caption).textSelection(.enabled)
                if let status = model.vaultStatuses[repo], status.signed, status.pinned {
                    Text("Signed vault \(status.short): the code carries its vault ID.")
                        .font(.caption).accessibilityIdentifier("repoQRVault")
                }
            } footer: {
                Text("Scan it with the pqvolt app on another device (Add repo > Scan QR). "
                     + "It is the same code as `pqvolt mobile link` on a computer. "
                     + "That device still needs its own GitHub token, or the token below, for private repos.")
            }
            Section {
                Toggle("Include this \(model.device.noun)'s token",
                       isOn: Binding(get: { model.qrIncludeToken },
                                     set: { on in Task { await model.setQRIncludeToken(on) } }))
                    .accessibilityIdentifier("includeTokenToggle")
                if model.qrIncludeToken {
                    Text(Self.tokenWarning(model.device.noun))
                        .font(.callout)
                        .foregroundStyle(.red)
                        .accessibilityIdentifier("tokenWarning")
                }
            } footer: {
                Text("Off: the code holds the repo URL only (nothing secret). Turning it on asks for Face ID first.")
            }
        }
        .navigationTitle("Show QR")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.loadVaultStatus(repo) }
    }

    @ViewBuilder
    private func code(_ text: String) -> some View {
        let withToken = model.qrIncludeToken
        let state = Self.codeState(withToken: withToken, captured: sceneCaptured,
                                   hidingAvailable: ScreenshotHidden<EmptyView>.isAvailable)
        HStack {
            Spacer()
            Group {
                if state == .refusedCaptured {
                    // Recording or mirroring: never show the token.
                    Text("Hidden while the screen is recorded or mirrored.")
                        .multilineTextAlignment(.center)
                        .foregroundStyle(.secondary)
                } else if state == .refusedNoHiding {
                    Label(Self.noHidingText, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                } else if let image = Self.image(text) {
                    let qr = Image(uiImage: image)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .padding(12)
                        .background(Color.white)
                    if withToken {
                        ScreenshotHidden { qr }
                    } else {
                        qr
                    }
                } else {
                    Text("The QR code could not be drawn.")
                }
            }
            .frame(width: 280, height: 280)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(state == .refusedNoHiding ? Self.noHidingText : "QR code")
            // Never the link itself: VoiceOver would read the token aloud.
            .accessibilityValue(state == .plain ? "repo only" : state == .hidden ? "repo and token" : "not shown")
            .accessibilityIdentifier("repoQRCode")
            Spacer()
        }
    }

    /// The QR code of `text` (CoreImage, error correction M), scaled up
    /// without smoothing.
    static func image(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/// Hosts `content` in a secure text field's canvas, which iOS leaves out of
/// screenshots and screen recordings (the same layer that hides a password
/// field). Not a public API for this: RepoQRView checks `isAvailable` first
/// and draws no token QR without it (review 25.4 D-L6); should the canvas
/// still be missing here, an empty view is returned, never the content.
struct ScreenshotHidden<Content: View>: UIViewRepresentable {
    /// Whether a secure text field has the canvas this relies on. UI tests:
    /// `-uiTestNoScreenshotHiding YES` makes it false (Debug builds only).
    @MainActor static var isAvailable: Bool {
        #if DEBUG
        if UserDefaults.standard.bool(forKey: "uiTestNoScreenshotHiding") { return false }
        #endif
        let field = UITextField()
        field.isSecureTextEntry = true
        return field.subviews.first != nil
    }

    @ViewBuilder let content: () -> Content

    final class Coordinator {
        var host: UIHostingController<Content>?
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> UIView {
        let host = UIHostingController(rootView: content())
        host.view.backgroundColor = .clear
        context.coordinator.host = host
        let field = UITextField()
        field.isSecureTextEntry = true
        guard let canvas = field.subviews.first else { return UIView() }
        canvas.subviews.forEach { $0.removeFromSuperview() }
        canvas.isUserInteractionEnabled = false
        host.view.translatesAutoresizingMaskIntoConstraints = false
        canvas.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: canvas.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: canvas.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: canvas.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: canvas.bottomAnchor),
        ])
        return canvas
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.host?.rootView = content()
    }
}
