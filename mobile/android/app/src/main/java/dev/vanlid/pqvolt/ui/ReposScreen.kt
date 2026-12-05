package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen

/** Vault repos (org vault or project repo, detected from the clone); add by GitHub URL or QR (`pqvolt mobile link`). */
@Composable
fun ReposScreen(state: AppState) {
    var url by rememberSaveable { mutableStateOf("") }
    Column {
        Header(state, "pqvolt", state.deviceName.takeIf { it.isNotBlank() }?.let { "This phone: $it" })
        ActionRow {
            TextButton(onClick = { state.open(Screen.Settings) }) { Text("Settings") }
            TextButton(onClick = { state.startScan() }, enabled = !state.busy) { Text("Scan QR") }
        }
        if (!state.hasToken) Text("Set a GitHub token in Settings first.", Modifier.padding(vertical = 4.dp))
        OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            label = { Text("GitHub repo URL") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = { state.addRepo(url); url = "" },
            enabled = url.isNotBlank() && !state.busy,
            modifier = Modifier.padding(vertical = 4.dp),
        ) { Text("Add repo") }
        ItemList(state.repos, label = { it.id }, detail = { "${it.kind} vault · ${it.url}" }) { state.open(Screen.Repo(it.id)) }
    }
}
