package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.vault.RemovalPlan
import dev.vanlid.pqvolt.formatTags

// 25.3 app gaps compared with the CLI: New project / New environment, Remove
// machine, Import .env (Copy as .env and Rotate key are on the Keys screen).

/**
 * New project ([project] null: an org vault project plus its first environment) or New environment
 * of [project]. Names follow Go's rules; the project name is shown as it will be saved. Non-secret
 * fields, so a dialog is fine. One fingerprint, then created and pushed.
 */
@Composable
fun NewEnvironmentDialog(state: AppState, repoId: String, project: String?, onDismiss: () -> Unit) {
    var projectName by remember { mutableStateOf("") }
    var envName by remember { mutableStateOf(if (project == null) "default" else "") }
    val saved = if (project != null) project else if (projectName.isEmpty()) null else state.projectNameFor(projectName)
    val projectError = if (project == null && projectName.isNotEmpty()) state.projectNameError(projectName) else null
    val envError = if (envName.isEmpty()) null else state.envNameError(envName)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (project == null) "New project" else "New environment") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                if (project == null) {
                    OutlinedTextField(
                        value = projectName,
                        onValueChange = { projectName = it },
                        label = { Text("Project name") },
                        singleLine = true,
                    )
                    when {
                        projectError != null -> Text(projectError, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                        saved != null -> Text("Saved as $saved", style = MaterialTheme.typography.bodySmall)
                    }
                }
                OutlinedTextField(
                    value = envName,
                    onValueChange = { envName = it },
                    label = { Text("Environment name") },
                    singleLine = true,
                )
                envError?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                Text(
                    "A new key is made for this phone only (the fingerprint checks this phone's keys in the repo " +
                        "first). Grant other machines afterwards. Created and pushed at once.",
                    Modifier.padding(top = 8.dp),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val p = saved ?: return@TextButton
                    onDismiss()
                    state.createEnvironment(repoId, p, envName)
                },
                enabled = saved != null && envName.isNotEmpty() && envError == null && !state.busy,
            ) { Text(if (project == null) "Create project" else "Create environment") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/**
 * Paste a .env (`pqvolt push -f` rules: # comments, `export `, quotes), Check lists the key names
 * it adds and replaces, Import writes them locally. The text is a secret: SecretTextField (masked,
 * no suggestions), a screen (FLAG_SECURE window), dropped on stop and when the screen closes.
 */
@Composable
fun ImportDotEnvScreen(state: AppState, s: Screen.ImportDotEnv) {
    var text by remember(s, state.stops) { mutableStateOf("") }
    val title = if (s.project.isEmpty()) s.env else "${s.project}/${s.env}"
    Column(Modifier.verticalScroll(rememberScrollState())) {
        Header(state, "Import .env", "${s.repoId} · $title")
        Text(
            "Paste KEY=VALUE lines, as `pqvolt push -f` reads them: # comments, `export ` and quotes are fine.",
            style = MaterialTheme.typography.bodySmall,
        )
        SecretTextField(
            value = text,
            onValueChange = { text = it; state.clearDotEnvPreview() },
            label = ".env text",
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
        )
        Button(onClick = { state.previewDotEnv(s, text) }, enabled = text.isNotEmpty() && !state.busy) { Text("Check") }
        state.dotenvPreview?.let { p ->
            if (p.new.isNotEmpty()) Text("New: " + p.new.joinToString(", "), Modifier.padding(top = 8.dp))
            if (p.replace.isNotEmpty()) {
                Text("Replaces: " + p.replace.joinToString(", "), Modifier.padding(top = 4.dp), color = MaterialTheme.colorScheme.error)
            }
            Button(
                onClick = { state.importDotEnv(s, text, p.count) },
                enabled = !state.busy,
                modifier = Modifier.padding(top = 8.dp),
            ) { Text("Import ${p.count} secret(s)") }
        }
    }
}

/** The repo's machines (codes from their records) with Remove (`pqvolt machine rm` for one machine). */
@Composable
fun MachinesScreen(state: AppState, s: Screen.Machines) {
    var rotate by remember(state.removalPlan) { mutableStateOf(true) }
    Column {
        Header(state, "Machines", s.repoId)
        Text(
            "Remove takes a machine out of the repo: its record and its access to every environment.",
            style = MaterialTheme.typography.bodySmall,
        )
        LazyColumn(Modifier.fillMaxWidth()) {
            items(state.machines) { m ->
                Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(m.id, style = MaterialTheme.typography.bodyLarge)
                        Text(
                            "${m.hostname} · ${m.keyType}${if (m.hasPq) " + ML-KEM" else ""}" +
                                formatTags(m.tags).let { if (it.isEmpty()) "" else " · $it" },
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (m.id == state.machineId) {
                        Text("this phone", style = MaterialTheme.typography.bodySmall)
                    } else {
                        OutlinedButton(onClick = { state.startRemoveMachine(s, m.id) }, enabled = !state.busy) { Text("Remove ${m.id}") }
                    }
                }
                HorizontalDivider()
            }
        }
    }
    state.removalPlan?.let { RemoveMachineDialog(state, s, it, rotate) { rotate = it } }
}

@Composable
private fun RemoveMachineDialog(state: AppState, s: Screen.Machines, plan: RemovalPlan, rotate: Boolean, setRotate: (Boolean) -> Unit) {
    val rotating = rotate
    AlertDialog(
        onDismissRequest = { state.cancelRemoveMachine() },
        title = { Text("Remove ${plan.machineId}?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("Access it loses:", style = MaterialTheme.typography.titleSmall)
                if (plan.envs.isEmpty()) Text("no environment") else plan.envs.forEach { Text(it, fontFamily = FontFamily.Monospace) }
                if (!plan.canRemove) {
                    Text(plan.reason, Modifier.padding(top = 8.dp), color = MaterialTheme.colorScheme.error)
                } else {
                    if (plan.envs.isNotEmpty()) {
                        Row(
                            Modifier.fillMaxWidth()
                                .toggleable(value = rotating, role = Role.Switch, onValueChange = setRotate)
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Rotate the keys (recommended)", Modifier.weight(1f))
                            Switch(checked = rotating, onCheckedChange = null)
                        }
                    }
                    Text(
                        removeText(plan, rotating),
                        Modifier.padding(top = 8.dp),
                        color = if (rotating || plan.envs.isEmpty()) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            if (plan.canRemove) {
                TextButton(onClick = { state.confirmRemoveMachine(s, rotating) }, enabled = !state.busy) { Text("Remove") }
            } else {
                TextButton(onClick = { state.cancelRemoveMachine() }) { Text("Close") }
            }
        },
        dismissButton = {
            if (plan.canRemove) TextButton(onClick = { state.cancelRemoveMachine() }) { Text("Cancel") }
        },
    )
}

/** What Remove machine does, in plain words (the same on iOS). */
fun removeText(plan: RemovalPlan, rotate: Boolean): String {
    val id = plan.machineId
    if (plan.envs.isEmpty()) return "$id is removed from this repo. It has no access to any environment, so no key changes. Pushed at once."
    val envs = plan.envs.joinToString(", ")
    return if (rotate) {
        "$id is removed from this repo and loses access to $envs. Each of these keys is rotated once: every secret " +
            "is re-encrypted with a new key that only the remaining machines get. Pushed at once."
    } else {
        "$id is removed from this repo and loses access to $envs, but the keys are NOT rotated: it still knows the " +
            "old keys until you rotate, so a copy of the vault it kept stays readable to it. \"Rotation pending\" " +
            "is shown until then. Pushed at once."
    }
}
