package dev.vanlid.nvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.vanlid.nvolt.AppState
import dev.vanlid.nvolt.Screen

/**
 * Join: StrongBox P-256 key + ML-KEM seed sealed under the fingerprint key,
 * machines/<id>.json pushed; then "ask another machine to grant <id>".
 */
@Composable
fun JoinScreen(state: AppState, s: Screen.Join) {
    val id = state.machineId.orEmpty()
    Column {
        Header(state, "Join ${s.repoId}")
        Text("Machine ID: $id", Modifier.padding(vertical = 4.dp))
        val hint = state.grantHint
        if (hint == null) {
            Text(
                "Registers this phone in the repo. Its keys stay in StrongBox; you will confirm with your fingerprint.",
                Modifier.padding(vertical = 4.dp),
            )
            Button(onClick = { state.join(s.repoId) }, enabled = !state.busy) { Text("Join") }
        } else {
            Text("Joined. Ask another machine to grant $id:", Modifier.padding(top = 8.dp))
            SelectionContainer {
                Text(hint, Modifier.padding(vertical = 8.dp), fontFamily = FontFamily.Monospace)
            }
            Text(
                "Run it inside the vault, once per environment. Then Sync here.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
