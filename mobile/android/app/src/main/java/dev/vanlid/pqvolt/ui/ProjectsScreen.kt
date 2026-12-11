package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.JoinStatus
import dev.vanlid.pqvolt.Screen

/**
 * The repo's screen: this phone's join status (with half-join recovery),
 * Sync/Push, and its projects. A project vault lists one entry.
 */
@Composable
fun ProjectsScreen(state: AppState, s: Screen.Repo) {
    val repo = state.repos.firstOrNull { it.id == s.repoId }
    val id = state.machineId
    var newProject by remember(s) { mutableStateOf(false) }
    var removeRepo by remember(s) { mutableStateOf(false) }
    Column {
        // The vault line (25.4) shares the subtitle row: no extra height on small screens.
        Header(state, s.repoId) { VaultLine(state, s.repoId, repo?.let { "${it.kind} vault" }) }
        when (state.joinStatus) {
            JoinStatus.JOINED -> Text("Joined as $id", Modifier.padding(vertical = 4.dp))
            JoinStatus.NOT_JOINED -> {
                Text("Not joined: this phone is not in this repo yet.", Modifier.padding(vertical = 4.dp))
                Button(onClick = { state.open(Screen.Join(s.repoId)) }, enabled = !state.busy) { Text("Join this phone") }
            }
            JoinStatus.INTERRUPTED -> Banner(
                "Join was interrupted: $id is in the repo but this phone never stored its sealed key. " +
                    "Redo join replaces the unfinished registration (same machine ID). " +
                    "If the phone was already granted, run `pqvolt machine rm $id` on another machine first.",
                "Redo join",
                enabled = !state.busy,
            ) { state.join(s.repoId) }
            JoinStatus.MISSING_REMOTE -> if (id != null) {
                Banner(
                    "This phone ($id) is not registered in this repo any more (removed?). Re-join registers it again with the same machine ID.",
                    "Re-join",
                    enabled = !state.busy,
                ) { state.join(s.repoId) }
            } else {
                Banner(
                    "This phone is not registered in this repo any more (removed?). Re-join registers it again; choose its machine name on the next screen.",
                    "Re-join",
                    enabled = !state.busy,
                ) { state.open(Screen.Join(s.repoId)) }
            }
            JoinStatus.UNKNOWN -> Unit
        }
        ActionRow {
            OutlinedButton(onClick = { state.sync(s.repoId) }, enabled = !state.busy) { Text("Sync") }
            OutlinedButton(onClick = { state.push(s.repoId) }, enabled = !state.busy) { Text("Push") }
            if (state.joinStatus == JoinStatus.JOINED) {
                OutlinedButton(onClick = { state.open(Screen.Machines(s.repoId)) }, enabled = !state.busy) { Text("Machines") }
            }
        }
        val showRepoQr = state.canShowQr(s.repoId) // GitHub repos only: the link format is GitHub-only.
        val joined = state.joinStatus == JoinStatus.JOINED
        if (showRepoQr || joined) {
            ActionRow {
                if (showRepoQr) OutlinedButton(onClick = { state.open(Screen.RepoQr(s.repoId)) }) { Text("Show QR") }
                if (joined) OutlinedButton(onClick = { state.open(Screen.MachineQr(s.repoId)) }, enabled = !state.busy) { Text("This phone's code") }
            }
        }
        // Same rows as before 25.3 (small screens): New project sits next to the "Projects" title.
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Projects", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            // Org vaults only: a project vault has exactly one (unnamed) project.
            if (joined && repo?.kind != "project") {
                TextButton(onClick = { newProject = true }, enabled = !state.busy) { Text("New project") }
            }
            TextButton(onClick = { removeRepo = true }, enabled = !state.busy) { Text("Remove repo", color = MaterialTheme.colorScheme.error) }
        }
        ItemList(state.projects, label = { it.ifEmpty { "(project vault)" } }) { state.open(Screen.Envs(s.repoId, it)) }
    }
    if (newProject) NewEnvironmentDialog(state, s.repoId, null) { newProject = false }
    if (removeRepo) RemoveRepoDialog(s.repoId, id.takeIf { state.joinStatus != JoinStatus.NOT_JOINED }, { removeRepo = false }) {
        removeRepo = false
        state.removeRepo(s.repoId)
    }
}

/** Remove repo (V15): what goes and what stays, then Remove / Cancel. */
@Composable
private fun RemoveRepoDialog(repoId: String, machineId: String?, onDismiss: () -> Unit, onRemove: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Remove $repoId from this phone?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    "This phone forgets the repo: its copy, the vault ID it confirmed, and this phone's keys for it. " +
                        "Changes not pushed yet are lost. Nothing is pushed.",
                )
                if (machineId != null) {
                    Text(
                        "This phone's machine record ($machineId) stays in the vault: remove it on a computer with " +
                            "pqvolt machine rm $machineId",
                        Modifier.padding(top = 8.dp),
                    )
                }
                Text("Adding the repo again starts over: confirm the vault, Join, and get granted again.", Modifier.padding(top = 8.dp))
            }
        },
        confirmButton = { TextButton(onClick = onRemove) { Text("Remove", color = MaterialTheme.colorScheme.error) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun Banner(text: String, action: String, enabled: Boolean, onClick: () -> Unit) {
    Card(
        Modifier.fillMaxWidth().padding(vertical = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer),
    ) {
        Column(Modifier.padding(12.dp)) {
            Text(text)
            Button(onClick = onClick, enabled = enabled, modifier = Modifier.padding(top = 8.dp)) { Text(action) }
        }
    }
}
