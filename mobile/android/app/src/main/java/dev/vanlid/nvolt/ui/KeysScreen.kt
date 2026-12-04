package dev.vanlid.nvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import dev.vanlid.nvolt.AppState
import dev.vanlid.nvolt.Screen

/** Secret names only; values are revealed one at a time on the Secret screen. */
@Composable
fun KeysScreen(state: AppState, s: Screen.Keys) {
    Column {
        Header(state, s.env, "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        ActionRow {
            OutlinedButton(onClick = { state.open(Screen.Secret(s.repoId, s.project, s.env, null)) }) { Text("Add secret") }
            OutlinedButton(onClick = { state.open(Screen.Grant(s.repoId, s.project, s.env)) }) { Text("Grant access") }
        }
        ItemList(state.keys, label = { it }) { state.open(Screen.Secret(s.repoId, s.project, s.env, it)) }
    }
}
