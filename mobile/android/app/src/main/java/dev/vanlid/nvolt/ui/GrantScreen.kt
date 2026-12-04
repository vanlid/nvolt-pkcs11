package dev.vanlid.nvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.vanlid.nvolt.AppState
import dev.vanlid.nvolt.Screen

/** Pick a machine; the env's master key is wrapped for it per vault policy (Push publishes). */
@Composable
fun GrantScreen(state: AppState, s: Screen.Grant) {
    Column {
        Header(state, "Grant ${s.env}", "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        Text("Tap a machine to give it access to ${s.env}. Needs your fingerprint.", Modifier.padding(vertical = 4.dp))
        ItemList(
            state.machines.filter { it.id != state.machineId },
            label = { it.id },
            detail = { "${it.hostname} · ${it.keyType}" + if (it.hasPq) " · hybrid" else "" },
        ) { if (!state.busy) state.grant(s, it.id) }
    }
}
