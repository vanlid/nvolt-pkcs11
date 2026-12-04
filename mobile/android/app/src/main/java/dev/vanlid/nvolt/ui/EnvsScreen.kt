package dev.vanlid.nvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.Composable
import dev.vanlid.nvolt.AppState
import dev.vanlid.nvolt.Screen

@Composable
fun EnvsScreen(state: AppState, s: Screen.Envs) {
    Column {
        Header(state, "Environments", "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        ItemList(state.envs, label = { it }) { state.open(Screen.Keys(s.repoId, s.project, it)) }
    }
}
