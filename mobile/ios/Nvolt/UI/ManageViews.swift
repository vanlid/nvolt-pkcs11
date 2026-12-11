import SwiftUI

// 25.3 app gaps compared with the CLI: New project / New environment,
// Rotate key, Remove machine, .env import and copy.

/// New project (org vaults: name + first environment) or New environment
/// of `project`. The names follow Go's rules (VaultNaming); the project name
/// is shown as it will be saved. One Face ID, then created and pushed.
struct NewEnvironmentSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let repo: String
    /// nil: a new project (the name is asked); else a new environment of it.
    let project: String?
    @State private var projectName = ""
    @State private var envName: String

    init(repo: String, project: String?) {
        self.repo = repo
        self.project = project
        _envName = State(initialValue: project == nil ? "default" : "")
    }

    private var projectResult: Result<String, VaultError>? {
        guard project == nil else { return nil }
        return VaultNaming.project(projectName)
    }

    private var envError: String? { envName.isEmpty ? nil : VaultNaming.environmentError(envName) }

    private var target: String? {
        if let project { return project }
        if case .success(let p) = projectResult { return p }
        return nil
    }

    var body: some View {
        NavigationStack {
            Form {
                if project == nil {
                    Section {
                        TextField("Project name", text: $projectName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("newProjectField")
                        if !projectName.isEmpty {
                            switch projectResult {
                            case .success(let p)?:
                                Text("Saved as \(p)").font(.caption).foregroundStyle(.secondary)
                                    .accessibilityIdentifier("projectPreview")
                            case .failure(let e)?:
                                Text(e.message).font(.caption).foregroundStyle(.red)
                                    .accessibilityIdentifier("projectError")
                            case nil:
                                EmptyView()
                            }
                        }
                    } header: {
                        Text("Project")
                    } footer: {
                        Text("Named as `pqvolt push -p` names it: lowercase letters, digits, '-' and '_'.")
                    }
                }
                Section {
                    TextField("Environment name", text: $envName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("newEnvField")
                    if let envError {
                        Text(envError).font(.caption).foregroundStyle(.red).accessibilityIdentifier("envError")
                    }
                } header: {
                    Text("Environment")
                } footer: {
                    Text("A new key is made for this \(model.device.noun) only (Face ID checks this \(model.device.noun)'s "
                         + "keys in the repo first). Grant other machines afterwards. Created and pushed at once.")
                }
                Section {
                    Button(project == nil ? "Create project" : "Create environment") {
                        guard let p = target else { return }
                        let env = envName
                        Task {
                            if await model.createEnvironment(repo, project: p, environment: env) { dismiss() }
                        }
                    }
                    .disabled(target == nil || envName.isEmpty || envError != nil || model.isBusy)
                    .accessibilityIdentifier("createEnvButton")
                }
            }
            .navigationTitle(project == nil ? "New project" : "New environment")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.accessibilityIdentifier("newEnvCancelButton")
                }
            }
        }
    }
}

/// Paste a .env (the CLI's `push -f` rules: comments, `export `, quotes),
/// check which keys it adds and replaces (names only), then import them
/// locally. The pasted text is a secret: the field has every protection of
/// the value field, it is dropped on background and when the screen closes.
struct ImportDotEnvView: View {
    @Environment(AppModel.self) private var model
    let ref: EnvRef
    @State private var text = ""
    @State private var preview: DotEnvPreview?

    var body: some View {
        Form {
            Section {
                // A secret (every value of a .env): the value field's options.
                // scripts/check-secret-fields.sh checks these stay.
                TextField(".env text", text: $text, axis: .vertical)
                    .font(.body.monospaced())
                    .lineLimit(6...14)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                    .keyboardType(.asciiCapable)
                    .textContentType(nil)
                    .writingToolsBehavior(.disabled)
                    .privacySensitive()
                    .accessibilityIdentifier("dotenvField")
                Button("Check") {
                    let t = text
                    Task { preview = await model.previewDotEnv(ref, text: t) }
                }
                .disabled(text.isEmpty || model.isBusy)
                .accessibilityIdentifier("checkDotEnvButton")
            } header: {
                Text("Paste a .env file")
            } footer: {
                Text("KEY=VALUE lines, as `pqvolt push -f` reads them: # comments, `export ` and quotes are fine.")
            }
            if let preview {
                Section("Keys") {
                    if !preview.new.isEmpty {
                        Text("New: " + preview.new.joined(separator: ", ")).accessibilityIdentifier("dotenvNew")
                    }
                    if !preview.replace.isEmpty {
                        Text("Replaces: " + preview.replace.joined(separator: ", "))
                            .foregroundStyle(.orange)
                            .accessibilityIdentifier("dotenvReplace")
                    }
                    Button("Import \(preview.count) secret(s)") {
                        let t = text
                        let n = preview.count
                        Task {
                            if await model.importDotEnv(ref, text: t, count: n) { text = "" }
                        }
                    }
                    .disabled(model.isBusy)
                    .accessibilityIdentifier("importDotEnvButton")
                }
            }
        }
        .navigationTitle("Import .env")
        .navigationBarTitleDisplayMode(.inline)
        .onChange(of: text) { preview = nil }
        // Background drops the pasted text.
        .onChange(of: model.privacyEpoch) { text = ""; preview = nil }
    }
}

/// The repo's machines (codes from their records) with Remove machine:
/// `pqvolt machine rm` for one machine, confirmed in a sheet that names
/// every environment it touches.
struct MachinesView: View {
    @Environment(AppModel.self) private var model
    let repo: String
    @State private var rotate = true

    var body: some View {
        let own = model.identities[repo]?.machineID
        List {
            Section {
                ForEach(model.machines[repo] ?? []) { m in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(m.id).font(.body.monospaced())
                            Text("\(m.hostname) · \(m.keyType)\(m.hasPQ ? " + ML-KEM" : "")").font(.caption)
                            Text(m.code.isEmpty ? "no machine code" : "code \(m.code)")
                                .font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if m.id == own {
                            Text("this \(model.device.noun)").font(.caption).foregroundStyle(.secondary)
                        } else {
                            Button("Remove", role: .destructive) {
                                rotate = true // rotation is the default every time
                                Task { await model.startRemoveMachine(repo, machineID: m.id) }
                            }
                            .buttonStyle(.borderless)
                            .disabled(model.isBusy)
                            .accessibilityLabel("Remove \(m.id)")
                            .accessibilityIdentifier("remove-\(m.id)")
                        }
                    }
                }
            } footer: {
                Text("Remove takes a machine out of the repo: its record and its access to every environment.")
            }
        }
        .navigationTitle("Machines")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.loadMachines(repo) }
        .sheet(isPresented: Binding(get: { model.removalPlan != nil }, set: { if !$0 { model.cancelRemoveMachine() } })) {
            if let plan = model.removalPlan {
                RemoveMachineSheet(plan: plan, rotate: $rotate) {
                    let r = rotate && plan.canRotate
                    Task { await model.confirmRemoveMachine(repo, rotate: r) }
                }
            }
        }
    }
}

/// Confirms Remove machine: what it touches, a "Rotate the keys
/// (recommended)" switch (on by default, off and explained when this device
/// cannot rotate one of them), and what each choice does.
private struct RemoveMachineSheet: View {
    @Environment(\.dismiss) private var dismiss
    let plan: RemovalPlan
    @Binding var rotate: Bool
    let onRemove: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section("Machine") {
                    Text(plan.machineID).font(.body.monospaced())
                    if !plan.hostname.isEmpty { Text(plan.hostname).font(.caption) }
                }
                Section("Access it loses") {
                    if plan.envs.isEmpty { Text("No environment.").foregroundStyle(.secondary) }
                    ForEach(plan.envs, id: \.label) { e in
                        Text(e.label).font(.body.monospaced()).accessibilityIdentifier("removeEnv-\(e.label)")
                    }
                }
                if !plan.canRemove {
                    Section {
                        Text(plan.reason).foregroundStyle(.red).accessibilityIdentifier("removeRefusal")
                    }
                } else {
                    Section {
                        if !plan.envs.isEmpty {
                            Toggle("Rotate the keys (recommended)", isOn: Binding(get: { rotate && plan.canRotate },
                                                                                   set: { rotate = $0 }))
                                .disabled(!plan.canRotate)
                                .accessibilityIdentifier("removeRotateToggle")
                            if !plan.canRotate {
                                Text(plan.rotateReason).font(.caption).foregroundStyle(.orange)
                                    .accessibilityIdentifier("removeRotateReason")
                            }
                        }
                        Text(RemoveText.confirmation(plan: plan, rotate: rotate && plan.canRotate))
                            .foregroundStyle(rotate && plan.canRotate || plan.envs.isEmpty ? Color.primary : Color.red)
                            .accessibilityIdentifier("removeExplanation")
                    }
                }
                Section {
                    VStack(spacing: 12) {
                        if plan.canRemove {
                            Button(role: .destructive, action: onRemove) {
                                Text("Remove").frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .accessibilityIdentifier("removeConfirmButton")
                        }
                        Button { dismiss() } label: {
                            Text(plan.canRemove ? "Cancel" : "Close").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("removeCancelButton")
                    }
                    .listRowBackground(Color.clear)
                }
            }
            .navigationTitle("Remove machine?")
            .navigationBarTitleDisplayMode(.inline)
        }
        // Large: the environments, the switch, the explanation and the buttons all fit.
        .presentationDetents([.large])
    }
}

/// What Remove machine does, in plain words (the same on Android).
enum RemoveText {
    static func confirmation(plan: RemovalPlan, rotate: Bool) -> String {
        let id = plan.machineID
        if plan.envs.isEmpty {
            return "\(id) is removed from this repo. It has no access to any environment, so no key changes. Pushed at once."
        }
        let envs = plan.envs.map(\.label).joined(separator: ", ")
        if rotate {
            return "\(id) is removed from this repo and loses access to \(envs). Each of these keys is rotated once: "
                + "every secret is re-encrypted with a new key that only the remaining machines get. Pushed at once."
        }
        return "\(id) is removed from this repo and loses access to \(envs), but the keys are NOT rotated: it still "
            + "knows the old keys until you rotate, so a copy of the vault it kept stays readable to it. "
            + "\"Rotation pending\" is shown until then. Pushed at once."
    }
}
