package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.vault.RepoUrlInfo

/**
 * Vault repos (org vault or project repo, detected from the clone); add by
 * https URL (GitHub or another git host) or QR (`pqvolt mobile link`, GitHub only).
 */
@Composable
fun ReposScreen(state: AppState) {
    var url by rememberSaveable { mutableStateOf("") }
    Column {
        Header(state, "pqvolt", state.deviceName.takeIf { it.isNotBlank() }?.let { "This phone: $it" })
        ActionRow {
            TextButton(onClick = { state.open(Screen.Settings) }) { Text("Settings") }
            TextButton(onClick = { state.startScan() }, enabled = !state.busy) { Text("Scan QR") }
        }
        val pending = state.pendingHost
        if (pending != null) {
            // one step at a time: the host and its token question replace the list until answered
            HostTokenForm(state, pending)
            return@Column
        }
        if (!state.hasToken) Text("Set a GitHub token in Settings first.", Modifier.padding(vertical = 4.dp))
        OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            label = { Text("Repo URL") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = { state.addRepo(url); url = "" },
            enabled = url.isNotBlank() && !state.busy,
            modifier = Modifier.padding(vertical = 4.dp),
        ) { Text("Add repo") }
        Text(
            "GitHub: https://github.com/owner/repo. Other git hosts (GitLab, Gitea, Bitbucket, self-hosted): their https URL.",
            style = MaterialTheme.typography.bodySmall,
        )
        ItemList(state.repos, label = { it.id }, detail = { "${it.kind} vault · ${it.url}" }) { state.open(Screen.Repo(it.id)) }
    }
}

/**
 * A repo URL on a git host without a stored token: shows the host and asks
 * for its token once (inline, not a dialog: the activity's FLAG_SECURE
 * covers it). Nothing is stored or cloned before a button is pressed.
 */
@Composable
private fun HostTokenForm(state: AppState, info: RepoUrlInfo) {
    var user by remember(info) { mutableStateOf("") }
    var token by remember(info, state.stops) { mutableStateOf("") }
    Column(Modifier.padding(vertical = 8.dp)) {
        Text("Token for ${info.host}", style = MaterialTheme.typography.titleMedium)
        Text(
            "${info.url} is on ${info.host}, not GitHub. pqvolt sends this token only to https://${info.host}, " +
                "never to GitHub or another host. Use a token with read/write access to the vault repo only. " +
                "No token: public repos only.",
            Modifier.padding(vertical = 4.dp),
        )
        OutlinedTextField(
            value = user,
            onValueChange = { user = it },
            label = { Text("User name") },
            placeholder = { Text(info.username) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        SecretTextField(
            value = token,
            onValueChange = { token = it },
            label = "Host token",
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        ActionRow {
            Button(onClick = { state.saveHostTokenAndAdd(user, token); token = "" }, enabled = token.isNotBlank() && !state.busy) {
                Text("Save token and add")
            }
            OutlinedButton(onClick = { state.addPendingWithoutToken() }, enabled = !state.busy) { Text("Add without token") }
            TextButton(onClick = { state.dismissHostToken() }) { Text("Cancel") }
        }
    }
}
