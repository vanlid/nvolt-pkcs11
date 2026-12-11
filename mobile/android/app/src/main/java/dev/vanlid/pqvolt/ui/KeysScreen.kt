package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.ui.platform.testTag
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen

/**
 * Secret names only; values are revealed one at a time on the Secret screen.
 * Shows whether this environment is unlocked in this session, with Lock
 * (unlocking happens automatically on Reveal/Save, with the fingerprint).
 * 25.3: Import .env, Copy as .env (clipboard only, warned first), Rotate key.
 */
@Composable
fun KeysScreen(state: AppState, s: Screen.Keys) {
    val context = LocalContext.current
    var confirmRotate by remember(s) { mutableStateOf(false) }
    var confirmCopy by remember(s) { mutableStateOf(false) }
    val title = if (s.project.isEmpty()) s.env else "${s.project}/${s.env}"
    Column {
        Header(state, s.env, "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        RotationPendingBanner(state.rotationPending, enabled = !state.busy) { state.rotate(s.repoId, s.project, s.env) }
        val open = state.isUnlocked(s.repoId, s.project, s.env)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                if (open) "Unlocked" else "Locked",
                Modifier.weight(1f).padding(vertical = 4.dp),
                style = MaterialTheme.typography.bodyLarge,
            )
            OutlinedButton(onClick = { state.lock() }, enabled = open && !state.busy) { Text("Lock") }
        }
        ActionRow {
            OutlinedButton(onClick = { state.open(Screen.Secret(s.repoId, s.project, s.env, null)) }) { Text("Add secret") }
            OutlinedButton(onClick = { state.open(Screen.Grant(s.repoId, s.project, s.env)) }) { Text("Grant access") }
        }
        ActionRow {
            OutlinedButton(onClick = { state.open(Screen.ImportDotEnv(s.repoId, s.project, s.env)) }) { Text("Import .env") }
            OutlinedButton(onClick = { confirmCopy = true }, enabled = state.keys.isNotEmpty() && !state.busy) { Text("Copy as .env") }
            OutlinedButton(onClick = { confirmRotate = true }, enabled = !state.busy) { Text("Rotate key") }
        }
        if (state.keyStatuses.none { !it.verified }) {
            ItemList(state.keys, label = { it }) { state.open(Screen.Secret(s.repoId, s.project, s.env, it)) }
        } else {
            KeyListWithUnverified(state, s)
        }
    }
    if (confirmRotate) {
        AlertDialog(
            onDismissRequest = { confirmRotate = false },
            title = { Text("Rotate key?") },
            text = { Text(rotateText(title)) },
            confirmButton = {
                TextButton(onClick = { confirmRotate = false; state.rotate(s.repoId, s.project, s.env) }) { Text("Rotate and push") }
            },
            dismissButton = { TextButton(onClick = { confirmRotate = false }) { Text("Cancel") } },
        )
    }
    if (confirmCopy) {
        AlertDialog(
            onDismissRequest = { confirmCopy = false },
            title = { Text("Copy as .env?") },
            text = {
                Text(
                    "Copies every value of $title to the clipboard as plain text. Anything that can read the " +
                        "clipboard during the next 60 s can read them.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmCopy = false
                    state.copyDotEnv(s) { SecretClipboard.copy(context, it) }
                }) { Text("Copy") }
            },
            dismissButton = { TextButton(onClick = { confirmCopy = false }) { Text("Cancel") } },
        )
    }
}

/**
 * A signed vault's key list with files that do not verify (25.4): those rows show the "Unverified" badge
 * and Go's reason and cannot be opened (no reveal, copy or edit); the others open as usual.
 */
@Composable
private fun KeyListWithUnverified(state: AppState, s: Screen.Keys) {
    LazyColumn(Modifier.fillMaxWidth()) {
        items(state.keys) { key ->
            val problem = state.unverifiedProblem(key)
            if (problem == null) {
                Column(Modifier.fillMaxWidth().clickable { state.open(Screen.Secret(s.repoId, s.project, s.env, key)) }.padding(vertical = 12.dp)) {
                    Text(key, style = MaterialTheme.typography.bodyLarge)
                }
            } else {
                Column(Modifier.fillMaxWidth().padding(vertical = 12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(key, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(
                            "Unverified",
                            Modifier.testTag(UNVERIFIED_BADGE_TAG),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    Text(problem, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
            HorizontalDivider()
        }
    }
}

const val UNVERIFIED_BADGE_TAG = "unverifiedBadge"

/** What Rotate key does, in plain words (the same on iOS). */
fun rotateText(env: String) =
    "Rotate the key of $env? Every secret is re-encrypted with a new key, wrapped for the same machines; " +
        "machines removed earlier cannot read anything afterwards. Pushed at once."
