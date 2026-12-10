package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen

@Composable
fun EnvsScreen(state: AppState, s: Screen.Envs) {
    var newEnv by remember(s) { mutableStateOf(false) }
    Column {
        Header(state, "Environments", "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        ActionRow {
            OutlinedButton(onClick = { newEnv = true }, enabled = !state.busy) { Text("New environment") }
        }
        ItemList(state.envs, label = { it }) { state.open(Screen.Keys(s.repoId, s.project, it)) }
    }
    if (newEnv) NewEnvironmentDialog(state, s.repoId, s.project) { newEnv = false }
}
