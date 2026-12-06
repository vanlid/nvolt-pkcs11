package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.Composable
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen

@Composable
fun EnvsScreen(state: AppState, s: Screen.Envs) {
    Column {
        Header(state, "Environments", "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        ItemList(state.envs, label = { it }) { state.open(Screen.Keys(s.repoId, s.project, it)) }
    }
}
