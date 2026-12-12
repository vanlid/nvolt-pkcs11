package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.UpdateState
import dev.vanlid.pqvolt.UpdateText
import dev.vanlid.pqvolt.vault.UpdateChannelStore

const val UPDATE_STATUS_TAG = "updateStatus"
const val INCLUDE_RC_TAG = "includeRc"

/** Settings > About: Check for updates, the channel setting, the update dialog. */
@Composable
fun UpdateSection(u: UpdateState) {
    Column(Modifier.padding(top = 8.dp)) {
        if (u.isDev) {
            Text(UpdateText.DEV_CHANNEL, style = MaterialTheme.typography.bodySmall)
            Text(UpdateText.DEV_NO_CHECK, style = MaterialTheme.typography.bodySmall)
        } else {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(UpdateText.INCLUDE_RC, Modifier.weight(1f))
                Switch(
                    checked = u.channel == UpdateChannelStore.RC,
                    onCheckedChange = { u.setIncludeRc(it) },
                    enabled = !u.working,
                    modifier = Modifier.testTag(INCLUDE_RC_TAG),
                )
            }
        }
        if (u.canCheck) OutlinedButton(onClick = { u.check() }, enabled = !u.working) { Text(UpdateText.BUTTON) }
        u.status?.let { Text(it, Modifier.testTag(UPDATE_STATUS_TAG), style = MaterialTheme.typography.bodySmall) }
    }
    if (!u.needsInstallPermission) u.offer?.let { o ->
        AlertDialog(
            onDismissRequest = { u.dismiss() },
            title = { Text(UpdateText.title(o)) },
            text = { Text(UpdateText.body(o)) },
            confirmButton = { TextButton(onClick = { u.downloadAndInstall() }) { Text(UpdateText.INSTALL_BUTTON) } },
            dismissButton = { TextButton(onClick = { u.dismiss() }) { Text(UpdateText.NOT_NOW) } },
        )
    }
    if (u.needsInstallPermission) {
        AlertDialog(
            onDismissRequest = { u.dismiss() },
            title = { Text(UpdateText.PERMISSION_TITLE) },
            text = { Text(UpdateText.PERMISSION_BODY) },
            confirmButton = { TextButton(onClick = { u.openInstallSetting() }) { Text(UpdateText.OPEN_SETTINGS) } },
            dismissButton = { TextButton(onClick = { u.dismiss() }) { Text(UpdateText.NOT_NOW) } },
        )
    }
}
