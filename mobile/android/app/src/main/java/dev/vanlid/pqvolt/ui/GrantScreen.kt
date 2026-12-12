package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import dev.vanlid.pqvolt.Approval
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AccessInfo
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.VouchRequest
import dev.vanlid.pqvolt.VouchText
import androidx.compose.ui.platform.testTag
import dev.vanlid.pqvolt.formatTags

/**
 * Access to one environment (Go ListAccess, grantable first). Machines Grant
 * would accept: tap to approve (25.3): the dialog shows the vault record's machine
 * code; Grant is offered after "Scan device QR" matched it, or after "Codes match"
 * (compared by eye), never after a mismatch. "Approve by scan" scans first and
 * looks the machine up. Machines with access (not this phone): greyed
 * "has access (v1 | hybrid v2 | classical-v1, <classical alg>)", multi-selectable for Revoke (one button; the
 * confirm dialog has a "Rotate the key (recommended)" switch, on by default), plus an explicit "Re-wrap as v2" for a v1 wrap.
 * Refused machines show Go's reason. Grant, re-wrap and revoke need the env
 * unlocked (one fingerprint); revoke pushes right away, the others via Push.
 */
@Composable
fun GrantScreen(state: AppState, s: Screen.Grant) {
    var selected by remember(s) { mutableStateOf(setOf<String>()) }
    var confirm by remember(s) { mutableStateOf(false) }
    var rotate by remember(s) { mutableStateOf(true) }
    val rows = state.access.filter { it.id != state.machineId }
    // Drop selections that no longer have access (after a revoke reload).
    val selectable = rows.filter { it.hasAccess }.map { it.id }.toSet()
    val chosen = selected.intersect(selectable)
    Column {
        Header(state, "Access to ${s.env}", "${s.repoId} · ${s.project.ifEmpty { "(project vault)" }}")
        RotationPendingBanner(state.rotationPending, enabled = !state.busy) { state.rotate(s.repoId, s.project, s.env) }
        Text(
            "Tap a machine without access to grant it: compare its machine code with the device first. " +
                "Select machines with access to revoke them. Needs your fingerprint.",
            Modifier.padding(vertical = 4.dp),
        )
        ActionRow {
            OutlinedButton(onClick = { state.approveByScan(null) }, enabled = !state.busy) { Text("Approve by scan") }
            OutlinedButton(
                onClick = { rotate = true; confirm = true }, // rotation is the default every time
                enabled = chosen.isNotEmpty() && !state.busy,
            ) { Text("Revoke selected") }
        }
        LazyColumn(Modifier.fillMaxWidth()) {
            items(rows, key = { it.id }) { m ->
                AccessRow(
                    m,
                    enabled = !state.busy,
                    selected = m.id in chosen,
                    onGrant = { state.startApprove(m.id) },
                    onToggle = { selected = if (m.id in selected) selected - m.id else selected + m.id },
                    onRewrap = { state.rewrap(s, m.id) },
                    onVouch = { state.startVouch(s, m.id) },
                )
                HorizontalDivider()
            }
        }
    }
    state.approval?.let { ApproveDialog(state, s, it) }
    state.pendingVouch?.let { VouchDialog(state, it) }
    if (confirm) {
        val ids = chosen.sorted().joinToString(", ")
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text("Revoke access?") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text("Machines: $ids", style = MaterialTheme.typography.bodyLarge)
                    Row(
                        Modifier.fillMaxWidth()
                            .toggleable(value = rotate, role = Role.Switch, onValueChange = { rotate = it })
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Rotate the key (recommended)", Modifier.weight(1f))
                        Switch(checked = rotate, onCheckedChange = null)
                    }
                    if (rotate) {
                        Text(
                            "Removes the access of $ids to ${s.env}. The environment's key is then rotated: every secret " +
                                "in ${s.env} is re-encrypted with a new key that the removed machines never get, and the " +
                                "change is pushed. One fingerprint.",
                        )
                    } else {
                        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                            Text(
                                "Removes the access of $ids to ${s.env} and pushes, WITHOUT rotating the key. The removed " +
                                    "machines still know the old key and can decrypt every secret of ${s.env} they could read " +
                                    "before, until you rotate (Revoke selected, or `pqvolt rotate`). A \"rotation pending\" " +
                                    "note is recorded. One fingerprint.",
                                Modifier.padding(12.dp),
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    confirm = false
                    state.revoke(s, chosen.sorted(), rotate)
                    selected = emptySet()
                }) { Text("Revoke") }
            },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun AccessRow(
    m: AccessInfo,
    enabled: Boolean,
    selected: Boolean,
    onGrant: () -> Unit,
    onToggle: () -> Unit,
    onRewrap: () -> Unit,
    onVouch: () -> Unit,
) {
    val muted = LocalContentColor.current.copy(alpha = 0.5f)
    val rowModifier = Modifier.fillMaxWidth().let {
        when {
            m.canGrant -> it.clickable(enabled = enabled, onClick = onGrant)
            m.hasAccess -> it.clickable(enabled = enabled, onClick = onToggle)
            else -> it
        }
    }.padding(vertical = 12.dp)
    Row(rowModifier, verticalAlignment = Alignment.CenterVertically) {
        if (m.hasAccess) Checkbox(checked = selected, onCheckedChange = { onToggle() }, enabled = enabled)
        Column(Modifier.weight(1f)) {
            val color = if (m.canGrant) LocalContentColor.current else muted
            Text(m.id, style = MaterialTheme.typography.bodyLarge, color = color)
            val status = when {
                m.hasAccess -> m.accessLabel
                m.canGrant && m.memberStatus == "not-member" -> "no access · not a member yet: granting vouches for it"
                m.canGrant -> "no access · ${m.willGetLabel} · tap to grant"
                // Signed vault: re-admission is CLI-only (25.4).
                m.memberStatus == "removed" -> VouchText.removedHint(m.id)
                else -> m.reason.ifEmpty { "cannot be granted" }
            }
            val alg = if (m.hasAccess || m.classicalAlg.isEmpty()) "" else " · ${m.classicalAlg}"
            val tags = formatTags(m.tags).let { if (it.isEmpty()) "" else " $it" }
            Text("${m.hostname} · ${m.keyType}$tags$alg · $status", style = MaterialTheme.typography.bodySmall, color = color)
            Text(
                if (m.code.isNotEmpty()) "code ${m.code}" else "no machine code (its keys do not decode)",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = muted,
            )
        }
        if (m.canRewrap) {
            OutlinedButton(onClick = onRewrap, enabled = enabled) { Text("Re-wrap as v2") }
        }
        if (m.memberStatus == "pending") {
            OutlinedButton(onClick = onVouch, enabled = enabled, modifier = Modifier.testTag(VOUCH_TAG)) { Text("Vouch") }
        }
    }
}

const val VOUCH_TAG = "vouchButton"
const val VOUCH_GRANT_TAG = "vouchGrantButton"
const val VOUCH_CONFIRM_TAG = "vouchConfirmButton"
const val VOUCH_CODE_TAG = "vouchCode"
const val VOUCH_SCANNED_TAG = "vouchScanned"

/**
 * The vouch confirmation (25.4, signed vaults): the machine code (review 25.4: it covers the signing key too) and
 * the signing, device and PQ key fingerprints to compare with what the device shows. "Vouch and grant" (a machine
 * that is not a member yet) or "Vouch" (a pending machine) passes the confirmed code to Go, which refuses a machine
 * file that changed since; Cancel writes nothing.
 */
@Composable
private fun VouchDialog(state: AppState, v: VouchRequest) {
    AlertDialog(
        onDismissRequest = { state.cancelVouch() },
        title = { Text(VouchText.title(v.info.id)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(if (v.kind == VouchRequest.Kind.GRANT) VouchText.GRANT_BODY else VouchText.VOUCH_BODY)
                Text("Machine code", Modifier.padding(top = 8.dp), style = MaterialTheme.typography.titleSmall)
                Text(
                    v.code.ifEmpty { "(none)" }, Modifier.testTag(VOUCH_CODE_TAG),
                    style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
                )
                if (v.scanned) {
                    Text(VouchText.SCANNED_MATCH, Modifier.testTag(VOUCH_SCANNED_TAG), color = MaterialTheme.colorScheme.primary)
                }
                Text(VouchText.COMPARE, Modifier.padding(top = 8.dp), style = MaterialTheme.typography.bodySmall)
                for ((label, fp) in listOf("Signing key" to v.info.signingFp, "Device key" to v.info.publicKeyFp, "PQ key" to v.info.pqFp)) {
                    Text(label, Modifier.padding(top = 8.dp), style = MaterialTheme.typography.titleSmall)
                    Text(fp.ifEmpty { "(none)" }, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                }
            }
        },
        confirmButton = {
            val grant = v.kind == VouchRequest.Kind.GRANT
            TextButton(
                onClick = { state.confirmVouch() },
                enabled = !state.busy && v.info.signingFp.isNotEmpty() && v.code.isNotEmpty(),
                modifier = Modifier.testTag(if (grant) VOUCH_GRANT_TAG else VOUCH_CONFIRM_TAG),
            ) { Text(if (grant) "Vouch and grant" else "Vouch") }
        },
        dismissButton = { TextButton(onClick = { state.cancelVouch() }) { Text("Cancel") } },
    )
}

/** Where a device shows its machine code, for the dialog's instructions. */
const val CODE_SOURCES =
    "the pqvolt app: repo screen > This phone's code; a computer: `pqvolt machine show --qr`"

/**
 * Approving [a].machineId: its machine code from the vault record, then Scan device QR
 * (camera) or Codes match (compared by eye with what the device shows). A matching scan
 * offers Grant; a mismatch offers only Close.
 */
@Composable
private fun ApproveDialog(state: AppState, s: Screen.Grant, a: Approval) {
    AlertDialog(
        onDismissRequest = { state.cancelApprove() },
        title = { Text("Grant ${a.machineId}?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("Machine code in the vault:")
                Text(
                    a.code.ifEmpty { "(none: its keys do not decode)" },
                    style = MaterialTheme.typography.titleLarge,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(vertical = 8.dp),
                )
                when (a.result) {
                    Approval.Result.UNCHECKED -> Text(
                        "Check it against the device before you grant: scan its machine QR, or compare the code " +
                            "it shows ($CODE_SOURCES). Anyone who can push to the repo can add a machine record; " +
                            "the code ties it to the device in front of you.",
                    )
                    Approval.Result.MATCH -> Text("Match: the scanned code equals the vault's record.", color = MaterialTheme.colorScheme.primary)
                    Approval.Result.MISMATCH -> Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                        Text(a.detail, Modifier.padding(12.dp), color = MaterialTheme.colorScheme.onErrorContainer)
                    }
                }
            }
        },
        confirmButton = {
            when (a.result) {
                Approval.Result.MATCH -> TextButton(onClick = { state.confirmApprove(s) }, enabled = !state.busy) { Text("Grant") }
                Approval.Result.UNCHECKED -> if (a.code.isNotEmpty()) {
                    TextButton(onClick = { state.confirmApprove(s) }, enabled = !state.busy) { Text("Codes match, grant") }
                }
                Approval.Result.MISMATCH -> TextButton(onClick = { state.cancelApprove() }) { Text("Close") }
            }
        },
        dismissButton = {
            Row {
                if (a.result == Approval.Result.UNCHECKED && a.code.isNotEmpty()) {
                    TextButton(onClick = { state.approveByScan(a.machineId) }) { Text("Scan device QR") }
                }
                if (a.result != Approval.Result.MISMATCH) {
                    TextButton(onClick = { state.cancelApprove() }) { Text("Cancel") }
                }
            }
        },
    )
}
