package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen

/**
 * Secret names only; values are revealed one at a time on the Secret screen.
 * Shows whether this environment is unlocked in this session, with Lock
 * (unlocking happens automatically on Reveal/Save, with the fingerprint).
 */
@Composable
fun KeysScreen(state: AppState, s: Screen.Keys) {
    Column {
        Header(state, s.env, "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        RotationPendingBanner(state.rotationPending)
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
        ItemList(state.keys, label = { it }) { state.open(Screen.Secret(s.repoId, s.project, s.env, it)) }
    }
}
