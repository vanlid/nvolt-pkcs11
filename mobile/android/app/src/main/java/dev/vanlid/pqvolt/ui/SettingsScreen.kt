package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.TextButton
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.material3.Switch
import androidx.compose.ui.platform.testTag
import dev.vanlid.pqvolt.AppLock
import dev.vanlid.pqvolt.AppLockText
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.BuildConfig
import dev.vanlid.pqvolt.Screen

const val ABOUT_TEXT = "pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io."
const val REPO_URL = "https://github.com/pqvolt/pqvolt"
/** D1: About in the dev family. */
const val DEV_ABOUT_TEXT = "Development build (dev.vanlid.pqvolt.dev): a separate app next to pqvolt, signed with the dev key, " +
    "built from develop. Its keys and data are its own."

/** GitHub fine-grained token (contents read/write on the vault repos), stored StrongBox-encrypted. */
@Composable
fun SettingsScreen(state: AppState) {
    // Review 25.4 D-L5: the typed token is dropped on every stop, like the other secret drafts.
    var token by remember(state.stops) { mutableStateOf("") }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        Header(state, "Settings")
        Text(if (state.hasToken) "A token is stored." else "No token stored.", Modifier.padding(vertical = 4.dp))
        SecretTextField(
            value = token,
            onValueChange = { token = it },
            label = "GitHub token",
            singleLine = true,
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
            "Or scan the QR code from `pqvolt mobile link --repo <org/repo> --with-token` (repo + token).",
            Modifier.padding(top = 8.dp),
        )
        OutlinedButton(onClick = { state.startScan() }, enabled = !state.busy) { Text("Scan QR") }
        Text("Other git hosts", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
        if (state.hosts.isEmpty()) {
            Text("No tokens for other git hosts. Adding a repo on another host asks for its token.", Modifier.padding(vertical = 4.dp))
        }
        for ((host, user) in state.hosts) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("$host (user $user)", Modifier.weight(1f))
                TextButton(onClick = { state.removeHostToken(host) }, enabled = !state.busy) { Text("Remove") }
            }
        }
        Text(
            "Each token is sent only to its own host over https. Removing a token keeps the repos (public repos still sync).",
            style = MaterialTheme.typography.bodySmall,
        )
        state.fingerprint?.let { Text("This phone's key: $it", Modifier.padding(top = 16.dp)) }

        AppLockSetting(state.appLock)

        Text("About", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
        Text(ABOUT_TEXT, Modifier.padding(vertical = 4.dp))
        Text("Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", style = MaterialTheme.typography.bodySmall)
        UpdateSection(state.updates)
        if (LocalDevFamily.current) Text(DEV_ABOUT_TEXT, style = MaterialTheme.typography.bodySmall)
        val uri = LocalUriHandler.current
        TextButton(onClick = { uri.openUri(REPO_URL) }) { Text(REPO_URL) }
        Text("Questions and issues: open an issue there.", style = MaterialTheme.typography.bodySmall)
        TextButton(onClick = { state.open(Screen.License) }) { Text("License") }
    }
}

const val APP_LOCK_TAG = "appLockSwitch"

/** Settings > Lock app with fingerprint (rc1 A11): off by default; turning it on asks once first. */
@Composable
private fun AppLockSetting(lock: AppLock) {
    Text("App lock", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 24.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(AppLockText.TOGGLE, Modifier.weight(1f))
        Switch(
            checked = lock.enabled,
            onCheckedChange = { lock.setLockEnabled(it) },
            enabled = !lock.prompting,
            modifier = Modifier.testTag(APP_LOCK_TAG),
        )
    }
    lock.settingMessage?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    Text(AppLockText.FOOTER, style = MaterialTheme.typography.bodySmall)
}
