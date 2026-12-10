import SwiftUI

/// The environments of one project.
struct EnvsView: View {
    @Environment(AppModel.self) private var model
    let repo: String
    let project: String
    @State private var newEnv = false

    var body: some View {
        List {
            let envs = model.envs[AppModel.envsKey(repo, project)] ?? []
            if envs.isEmpty {
                Text("No environments.").foregroundStyle(.secondary)
            }
            ForEach(envs, id: \.self) { env in
                let ref = EnvRef(repo: repo, project: project, env: env)
                NavigationLink(value: Route.keys(ref)) {
                    HStack {
                        Text(env)
                        Spacer()
                        if model.isUnlocked(ref) {
                            Image(systemName: "lock.open").foregroundStyle(.secondary)
                        }
                    }
                }
                .accessibilityIdentifier("env-\(env)")
            }
            Section {
                Button {
                    newEnv = true
                } label: {
                    Label("New environment", systemImage: "plus.circle")
                }
                .disabled(model.isBusy)
                .accessibilityIdentifier("newEnvButton")
            }
        }
        .navigationTitle(project.isEmpty ? "Environments" : project)
        .task { await model.loadEnvs(repo, project: project) }
        .sheet(isPresented: $newEnv) {
            NewEnvironmentSheet(repo: repo, project: project).environment(model)
        }
    }
}
