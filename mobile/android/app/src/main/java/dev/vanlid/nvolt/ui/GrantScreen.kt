package dev.vanlid.nvolt.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.vanlid.nvolt.AccessInfo
import dev.vanlid.nvolt.AppState
import dev.vanlid.nvolt.Screen

/**
 * Grant: every machine of the repo with its access to this environment (Go
 * ListAccess, grantable first). Only machines Grant would accept are
 * selectable; granted ones are greyed "has access (v1 | hybrid v2)", with an
 * explicit "Re-wrap as v2" for a v1 wrap; refused ones show Go's reason.
 * Grant and re-wrap need the env unlocked (fingerprint); Push publishes.
 */
@Composable
fun GrantScreen(state: AppState, s: Screen.Grant) {
    Column {
        Header(state, "Grant ${s.env}", "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        Text("Tap a machine without access to give it access to ${s.env}. Needs your fingerprint.", Modifier.padding(vertical = 4.dp))
        LazyColumn(Modifier.fillMaxWidth()) {
            items(state.access.filter { it.id != state.machineId }, key = { it.id }) { m ->
                AccessRow(m, enabled = !state.busy, onGrant = { state.grant(s, m.id) }, onRewrap = { state.rewrap(s, m.id) })
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun AccessRow(m: AccessInfo, enabled: Boolean, onGrant: () -> Unit, onRewrap: () -> Unit) {
    val muted = LocalContentColor.current.copy(alpha = 0.5f)
    val rowModifier = Modifier.fillMaxWidth().let {
        if (m.canGrant) it.clickable(enabled = enabled, onClick = onGrant) else it
    }.padding(vertical = 12.dp)
    Row(rowModifier, verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            val color = if (m.canGrant) LocalContentColor.current else muted
            Text(m.id, style = MaterialTheme.typography.bodyLarge, color = color)
            val status = when {
                m.hasAccess -> "has access (" + (if (m.scheme == "v2") "hybrid v2" else m.scheme.ifEmpty { "unknown" }) + ")"
                m.canGrant -> "no access · tap to grant"
                else -> m.reason.ifEmpty { "cannot be granted" }
            }
            Text("${m.hostname} · ${m.keyType} · $status", style = MaterialTheme.typography.bodySmall, color = color)
        }
        if (m.canRewrap) {
            OutlinedButton(onClick = onRewrap, enabled = enabled) { Text("Re-wrap as v2") }
        }
    }
}
