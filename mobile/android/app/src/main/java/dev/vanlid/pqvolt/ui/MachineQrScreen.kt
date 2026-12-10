package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen

const val MACHINE_QR_TAG = "machineQr"

/**
 * This phone's machine QR and machine code in one repo (25.3): another device's
 * "Approve by scan" (or `pqvolt machine grant`, compared by eye) checks it before
 * granting this phone. The code comes from the phone's own keys (Go OwnMachine,
 * one fingerprint to read the ML-KEM key), never from the repo. Nothing secret:
 * the QR holds the machine ID and the code only.
 */
@Composable
fun MachineQrScreen(state: AppState, s: Screen.MachineQr) {
    Header(state, "This phone's code", s.repoId)
    Column(Modifier.verticalScroll(rememberScrollState())) {
        val own = state.ownMachine
        if (own == null) {
            Text("Reading this phone's keys (fingerprint)…", Modifier.padding(vertical = 8.dp))
            return@Column
        }
        QrCode(
            own.link,
            Modifier.padding(vertical = 8.dp).size(240.dp).align(Alignment.CenterHorizontally)
                .testTag(MACHINE_QR_TAG)
                .semantics { contentDescription = "Machine QR code" },
        )
        Text("Machine: ${own.id}", style = MaterialTheme.typography.bodyMedium)
        Text("Machine code:", Modifier.padding(top = 8.dp))
        Text(own.code, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
        Text(
            "To grant this phone, another device scans this QR (pqvolt app: Grant screen > Approve by scan), " +
                "or compares the code by eye (`pqvolt machine grant` prints it and asks). It covers both of this " +
                "phone's public keys; nothing secret is in it.",
            Modifier.padding(vertical = 8.dp),
            style = MaterialTheme.typography.bodySmall,
        )
        if (own.signingFp.isNotEmpty()) {
            Text("Signing key:", Modifier.padding(top = 8.dp))
            Text(own.signingFp, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
            Text(
                "Signed vault: a member who vouches for this phone compares this with the signing key its confirmation shows.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
        val warning = when {
            !own.inVault -> "This phone is not in the repo's machine list (removed, or not synced yet): there is nothing to grant."
            !own.signingMatches -> "WARNING: the repo's machine file for ${own.id} publishes another signing key " +
                "(${dev.vanlid.pqvolt.vault.SigningText.short(own.vaultSigningFp)}) than this phone's own " +
                "(${dev.vanlid.pqvolt.vault.SigningText.short(own.signingFp)}). Someone replaced it: do not let anyone vouch " +
                "for it. Remove the record and join again."
            !own.recordMatches -> "WARNING: the repo's record for ${own.id} does not match this phone's keys " +
                "(its code: ${own.vaultCode.ifEmpty { "none" }}). Someone changed it: do not let anyone grant it. " +
                "Remove the record and join again."
            else -> null
        }
        warning?.let {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                Text(it, Modifier.padding(12.dp), color = MaterialTheme.colorScheme.onErrorContainer)
            }
        }
    }
}
