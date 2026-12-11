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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen
import kotlinx.coroutines.delay

/** A revealed value is hidden again after this long. */
const val REVEAL_MILLIS = 30_000L

/**
 * One secret: reveal (fingerprint), copy, edit, delete; or add a new one when key is null.
 * Edit (shown only while the value is revealed) copies it into "New value"; that draft
 * is dropped together with the value (Hide, 30 s, Lock, stop, leaving, Save).
 */
@Composable
fun SecretScreen(state: AppState, s: Screen.Secret) {
    // Drafts are dropped on every stop together with the revealed value; a
    // draft filled by Edit also whenever that value goes (editDrops).
    var name by remember(s, state.stops) { mutableStateOf("") }
    var value by remember(s, state.stops, state.editDrops) { mutableStateOf("") }
    var confirmDelete by remember(s) { mutableStateOf(false) }
    val revealed = state.revealed
    val context = LocalContext.current

    LaunchedEffect(revealed) {
        if (revealed != null) {
            delay(REVEAL_MILLIS)
            state.hide()
        }
    }

    Column {
        Header(state, s.key ?: "New secret", "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }} · ${s.env}")
        if (s.key == null) {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        } else if (revealed == null) {
            Text("••••••••", Modifier.padding(vertical = 8.dp))
            Button(onClick = { state.reveal(s) }, enabled = !state.busy) { Text("Reveal") }
        } else {
            Text(revealed, Modifier.padding(vertical = 8.dp), fontFamily = FontFamily.Monospace)
            Text("Hidden again in 30 s. Copied values leave the clipboard after 60 s.", style = MaterialTheme.typography.bodySmall)
            ActionRow {
                OutlinedButton(onClick = { SecretClipboard.copy(context, revealed) }) { Text("Copy") }
                OutlinedButton(onClick = { state.edit()?.let { value = it } }) { Text("Edit") }
                OutlinedButton(onClick = { state.hide() }) { Text("Hide") }
            }
            if (state.editFilled) {
                Text("The edited value in New value is cleared when the value hides.", style = MaterialTheme.typography.bodySmall)
            }
        }

        SecretTextField(
            value = value,
            onValueChange = { value = it },
            label = if (s.key == null) "Value" else "New value",
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
        )
        val key = s.key ?: name.trim()
        ActionRow {
            Button(
                onClick = { state.save(s, key, value) { value = "" } },
                enabled = key.isNotEmpty() && value.isNotEmpty() && !state.busy,
            ) { Text("Save") }
            if (s.key != null && !confirmDelete) {
                TextButton(onClick = { confirmDelete = true }, enabled = !state.busy) { Text("Delete") }
            }
        }
        if (s.key != null && confirmDelete) {
            Text("Delete ${s.key}? It is removed locally; Push publishes it.")
            ActionRow {
                Button(onClick = { confirmDelete = false; state.delete(s) }) { Text("Yes, delete") }
                TextButton(onClick = { confirmDelete = false }) { Text("Cancel") }
            }
        }
    }
}
