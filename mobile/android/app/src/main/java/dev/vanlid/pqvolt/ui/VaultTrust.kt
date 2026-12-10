package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.vault.VaultStatus

/** The trust dialog's texts (the same on iOS). */
object TrustText {
    const val HELP = "Compare the vault ID with 'pqvolt vault show' on a computer you trust, or scan the vault's QR code."
    const val FORGET = "Forget this vault's ID? Only do this when the vault was deliberately re-created at the same " +
        "address. Afterwards the app shows the vault ID again and asks before using the vault."

    fun title(status: VaultStatus) = if (status.switched) "This vault switched to signed changes" else "Signed vault"
}

const val TRUST_VAULT_TAG = "trustVaultButton"
const val CANCEL_TRUST_TAG = "cancelTrustButton"
const val CLOSE_TRUST_TAG = "closeTrustButton"
const val FORGET_TRUST_TAG = "forgetTrustButton"
const val VAULT_LINE_TAG = "vaultLine"

/**
 * The trust dialog of a signed vault (25.4): the vault ID (20-character short form large, the full ID small)
 * and the members with their signing keys, to compare with `pqvolt vault show` on a computer the user trusts.
 * Nothing is pinned before "Trust this vault". Read-only (the repo screen's vault line, once trusted) it is the
 * vault's info: Close, and "Forget trust for this vault" (confirmed).
 */
@Composable
fun VaultTrustDialog(state: AppState) {
    val t = state.pendingTrust ?: return
    var confirmForget by remember(t) { mutableStateOf(false) }
    if (confirmForget) {
        AlertDialog(
            onDismissRequest = { confirmForget = false },
            title = { Text("Forget trust?") },
            text = { Text(TrustText.FORGET) },
            confirmButton = { TextButton(onClick = { state.forgetTrust(t.repoId) }) { Text("Forget trust") } },
            dismissButton = { TextButton(onClick = { confirmForget = false }) { Text("Cancel") } },
        )
        return
    }
    AlertDialog(
        onDismissRequest = { if (t.readOnly) state.cancelTrust() },
        title = { Text(TrustText.title(t.status)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("Vault ID", style = MaterialTheme.typography.titleSmall)
                Text(t.status.short, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                Text(t.status.vaultId, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                Text("Members", Modifier.padding(top = 12.dp), style = MaterialTheme.typography.titleSmall)
                if (t.status.members.isEmpty()) Text("None")
                t.status.members.forEach { m ->
                    Column(Modifier.padding(vertical = 2.dp)) {
                        Text(m.id, fontFamily = FontFamily.Monospace)
                        Text(m.line, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                    }
                }
                Text(TrustText.HELP, Modifier.padding(top = 12.dp))
                if (t.readOnly) {
                    TextButton(
                        onClick = { confirmForget = true },
                        modifier = Modifier.padding(top = 8.dp).testTag(FORGET_TRUST_TAG),
                    ) { Text("Forget trust for this vault", color = MaterialTheme.colorScheme.error) }
                }
            }
        },
        confirmButton = {
            if (t.readOnly) {
                TextButton(onClick = { state.cancelTrust() }, modifier = Modifier.testTag(CLOSE_TRUST_TAG)) { Text("Close") }
            } else {
                TextButton(onClick = { state.trustVault() }, modifier = Modifier.testTag(TRUST_VAULT_TAG)) { Text("Trust this vault") }
            }
        },
        dismissButton = {
            if (!t.readOnly) {
                TextButton(onClick = { state.cancelTrust() }, modifier = Modifier.testTag(CANCEL_TRUST_TAG)) { Text("Cancel") }
            }
        },
    )
}

/**
 * The repo screen's subtitle with its vault line: "<kind> vault · Signed vault <SHORT>" (tap: the trust dialog,
 * read-only once trusted) or "<kind> vault · Unsigned vault"; a vault ID that no longer matches (vault
 * re-created) shows Go's text and offers Forget trust.
 */
@Composable
fun VaultLine(state: AppState, repoId: String, kind: String?) {
    val st = state.vaultStatus
    val problem = state.vaultStatusError
    var confirmForget by remember(repoId) { mutableStateOf(false) }
    val prefix = kind?.let { "$it · " }.orEmpty()
    when {
        st != null && st.signed -> Text(
            prefix + "Signed vault ${st.short}" + if (st.pinned) "" else " (not trusted yet)",
            Modifier.clickable(enabled = !state.busy) { state.reviewVaultId(repoId) }.testTag(VAULT_LINE_TAG),
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            color = if (st.pinned) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        st != null -> Text(prefix + "Unsigned vault", Modifier.testTag(VAULT_LINE_TAG), style = MaterialTheme.typography.bodySmall)
        problem != null -> Column {
            Text(prefix + problem, Modifier.testTag(VAULT_LINE_TAG), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            if (problem.contains("vault ID mismatch")) {
                TextButton(onClick = { confirmForget = true }, enabled = !state.busy, modifier = Modifier.testTag(FORGET_TRUST_TAG)) {
                    Text("Forget trust for this vault")
                }
            }
        }
        kind != null -> Text(kind, style = MaterialTheme.typography.bodySmall)
    }
    if (confirmForget) {
        AlertDialog(
            onDismissRequest = { confirmForget = false },
            title = { Text("Forget trust?") },
            text = { Text(TrustText.FORGET) },
            confirmButton = {
                TextButton(onClick = { confirmForget = false; state.forgetTrust(repoId) }) { Text("Forget trust") }
            },
            dismissButton = { TextButton(onClick = { confirmForget = false }) { Text("Cancel") } },
        )
    }
}
