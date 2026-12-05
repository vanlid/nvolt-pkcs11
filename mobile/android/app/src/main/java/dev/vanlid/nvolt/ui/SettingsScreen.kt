package dev.vanlid.nvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.vanlid.nvolt.AppState

/** GitHub fine-grained token (contents read/write on the vault repos), stored StrongBox-encrypted. */
@Composable
fun SettingsScreen(state: AppState) {
    var token by remember { mutableStateOf("") }
    Column {
        Header(state, "Settings")
        Text(if (state.hasToken) "A token is stored." else "No token stored.", Modifier.padding(vertical = 4.dp))
        OutlinedTextField(
            value = token,
            onValueChange = { token = it },
            label = { Text("GitHub token") },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
            modifier = Modifier.fillMaxWidth(),
        )
        Text(
            "Fine-grained token with Contents: read and write on the vault repos only.",
            Modifier.padding(vertical = 4.dp),
        )
        ActionRow {
            Button(onClick = { state.saveToken(token); token = "" }, enabled = token.isNotBlank() && !state.busy) { Text("Save token") }
            Button(onClick = { state.saveToken("") }, enabled = state.hasToken && !state.busy) { Text("Remove token") }
        }
        Text(
            "Or scan the QR code from `nvolt mobile link --repo <org/repo> --with-token` (repo + token).",
            Modifier.padding(top = 8.dp),
        )
        OutlinedButton(onClick = { state.startScan() }, enabled = !state.busy) { Text("Scan QR") }
        state.fingerprint?.let { Text("This phone's key: $it", Modifier.padding(top = 16.dp)) }
    }
}
