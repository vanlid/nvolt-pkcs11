package dev.vanlid.pqvolt.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.TextButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.vault.OnboardingLink

/** Shows a camera QR scanner; calls onResult with the decoded text (once) or onCancel. */
typealias QrScannerUi = @Composable (onResult: (String) -> Unit, onCancel: () -> Unit) -> Unit

/**
 * The whole app: the current screen of [state]'s back stack, plus the message banner.
 * [scanner] is the camera seam (tests pass a fake; the camera cannot run on the JVM).
 */
@Composable
fun NvoltRoot(state: AppState, scanner: QrScannerUi = { onResult, onCancel -> CameraQrScanner(onResult, onCancel) }) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp)) {
                val fatal = state.fatal
                if (fatal != null) {
                    HardwareErrorScreen(fatal)
                    return@Column
                }
                if (state.scanning) {
                    BackHandler { state.cancelScan() }
                    scanner({ state.onScanned(it) }, { state.cancelScan() })
                    return@Column
                }
                if (state.machineScanning) {
                    BackHandler { state.cancelMachineScan() }
                    CompositionLocalProvider(LocalScanPurpose provides ScanPurpose.MACHINE) {
                        scanner({ state.onMachineScanned(it) }, { state.cancelMachineScan() })
                    }
                    return@Column
                }
                state.pendingLink?.let { LinkConfirmDialog(it, state) }
                BackHandler(enabled = state.stack.size > 1) { state.back() }
                if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                state.message?.let { MessageBanner(it, state) }
                RewriteDialog(state)
                VaultTrustDialog(state)
                when (val s = state.screen) {
                    Screen.Repos -> ReposScreen(state)
                    Screen.Settings -> SettingsScreen(state)
                    is Screen.Repo -> ProjectsScreen(state, s)
                    is Screen.Envs -> EnvsScreen(state, s)
                    is Screen.Keys -> KeysScreen(state, s)
                    is Screen.Secret -> SecretScreen(state, s)
                    is Screen.Join -> JoinScreen(state, s)
                    is Screen.Grant -> GrantScreen(state, s)
                    is Screen.RepoQr -> RepoQrScreen(state, s)
                    is Screen.MachineQr -> MachineQrScreen(state, s)
                    is Screen.Machines -> MachinesScreen(state, s)
                    is Screen.ImportDotEnv -> ImportDotEnvScreen(state, s)
                    Screen.License -> LicenseScreen(state)
                }
            }
        }
    }
}

/** StrongBox missing or refused: the app does not fall back to weaker keys. */
@Composable
private fun HardwareErrorScreen(message: String) {
    Column {
        Text("Hardware unavailable", style = MaterialTheme.typography.headlineSmall)
        Text(message, Modifier.padding(top = 8.dp))
        Text(
            "pqvolt keeps this phone's vault keys in StrongBox only and does not fall back to weaker storage.",
            Modifier.padding(top = 8.dp),
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

/** Shows what a scanned link will do; nothing is stored or cloned before Add. The token itself is never shown. */
@Composable
private fun LinkConfirmDialog(link: OnboardingLink, state: AppState) {
    AlertDialog(
        onDismissRequest = { state.dismissLink() },
        title = { Text("Add this repo?") },
        text = {
            Column {
                Text(link.repo)
                link.vaultId?.let {
                    Text("Signed vault: $it", Modifier.padding(top = 8.dp), style = MaterialTheme.typography.bodySmall)
                    Text(
                        "Adding checks that the repository is this vault and trusts it from then on.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (link.hasToken) {
                    Text(
                        "A GitHub token (hidden) will be stored on this phone, encrypted with a StrongBox key, " +
                            "replacing the current token.",
                        Modifier.padding(top = 8.dp),
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = { state.confirmLink() }) { Text("Add") } },
        dismissButton = { TextButton(onClick = { state.dismissLink() }) { Text("Cancel") } },
    )
}
