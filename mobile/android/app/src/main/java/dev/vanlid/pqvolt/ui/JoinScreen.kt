package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen

/**
 * Join: pick this phone's machine name (prefilled by Go SuggestMachineName,
 * validated by Go ValidateMachineName); the machine ID is Go MachineID(name,
 * fingerprint). StrongBox P-256 key + ML-KEM seed sealed under the fingerprint
 * key, machines/<id>.json pushed; then "ask another machine to grant <id>".
 */
@Composable
fun JoinScreen(state: AppState, s: Screen.Join) {
    Column {
        Header(state, "Join ${s.repoId}")
        val hint = state.grantHint
        if (hint == null) {
            val suggested = state.suggestedName
            if (suggested == null) {
                Text("Loading the repo's machines…", Modifier.padding(vertical = 4.dp))
                return@Column
            }
            // Keyed on the suggestion so it is prefilled once loaded; the user may edit it.
            var name by rememberSaveable(s.repoId, suggested) { mutableStateOf(suggested) }
            val error = state.nameError(name)
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Machine name") },
                singleLine = true,
                isError = error != null,
                supportingText = { Text(error ?: "The fingerprint suffix is added to make the machine ID.") },
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
                modifier = Modifier.fillMaxWidth(),
            )
            val id = state.previewMachineId(name)
            if (id != null) Text("Machine ID: $id", Modifier.padding(vertical = 4.dp))
            Text(
                "Registers this phone in the repo. Its keys stay in StrongBox; you will confirm with your fingerprint.",
                Modifier.padding(vertical = 4.dp),
            )
            Button(onClick = { state.join(s.repoId, name) }, enabled = id != null && !state.busy) { Text("Join") }
        } else {
            val id = state.machineId.orEmpty()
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
