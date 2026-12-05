package dev.vanlid.pqvolt.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen
import kotlinx.coroutines.delay

/** A revealed value is hidden again after this long. */
const val REVEAL_MILLIS = 30_000L

/** One secret: reveal (fingerprint), copy, edit, delete; or add a new one when key is null. */
@Composable
fun SecretScreen(state: AppState, s: Screen.Secret) {
    // Drafts are dropped on every stop together with the revealed value.
    var name by remember(s, state.stops) { mutableStateOf("") }
    var value by remember(s, state.stops) { mutableStateOf("") }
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
            Text("Hidden again in 30 s.", style = MaterialTheme.typography.bodySmall)
            ActionRow {
                OutlinedButton(onClick = { copySensitive(context, revealed) }) { Text("Copy") }
                OutlinedButton(onClick = { state.hide() }) { Text("Hide") }
            }
        }

        OutlinedTextField(
            value = value,
            onValueChange = { value = it },
            label = { Text(if (s.key == null) "Value" else "New value") },
            visualTransformation = PasswordVisualTransformation(),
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

/** Clipboard copy flagged sensitive, so the system clipboard preview does not show it. */
private fun copySensitive(context: Context, value: String) {
    val clip = ClipData.newPlainText("pqvolt secret", value).apply {
        description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    }
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
}
