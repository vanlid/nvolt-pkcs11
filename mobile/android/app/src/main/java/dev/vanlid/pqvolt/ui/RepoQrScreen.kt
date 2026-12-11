package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.hw.QrEncoder

const val REPO_QR_TAG = "repoQr"
const val INCLUDE_TOKEN_TAG = "includeToken"
const val REPO_QR_ERROR_TAG = "repoQrError"

/** The CLI's warning (`pqvolt mobile link --with-token`), for a token that now leaves this phone. */
const val QR_TOKEN_WARNING =
    "WARNING: this QR code contains this phone's secret GitHub token. Anyone who photographs it " +
        "(or this screen) gets access to the repo. Scan it only with your own device. The other device " +
        "keeps using this token for Sync and Push, so both devices then share it: revoking it on GitHub " +
        "cuts off both. Best is a token made for each device (fine-grained, this repo only, Contents " +
        "read/write). If someone else may have seen the code, revoke the token on GitHub and set a new one."

/**
 * Show QR: the repo's onboarding link as a QR code for the pqvolt app on
 * another device (Add repo > Scan QR), the same link as `pqvolt mobile link`
 * (Go BuildLink). Repo only unless "Include this phone's token" is on (after a
 * fresh fingerprint); that
 * switch is off whenever the screen opens and on every stop. The whole
 * window is FLAG_SECURE (MainActivity): no screenshots, blank in recents.
 */
@Composable
fun RepoQrScreen(state: AppState, s: Screen.RepoQr) {
    val url = state.repos.firstOrNull { it.id == s.repoId }?.url ?: s.repoId
    val withToken = state.qrIncludeToken
    Header(state, "Show QR", s.repoId)
    Column(Modifier.verticalScroll(rememberScrollState())) {
        state.qrLink?.let { link ->
            QrCode(
                link,
                Modifier.padding(vertical = 8.dp).size(280.dp).align(Alignment.CenterHorizontally)
                    .testTag(REPO_QR_TAG)
                    // Never the link itself: TalkBack would read the token aloud.
                    .semantics {
                        contentDescription = "QR code"
                        stateDescription = if (withToken) "repo and token" else "repo only"
                    },
            )
        }
        // Review 25.4 D-L1: no code without a checked vault, and the reason is shown.
        state.qrError?.let { Text(it, Modifier.padding(vertical = 8.dp).testTag(REPO_QR_ERROR_TAG), color = MaterialTheme.colorScheme.error) }
        Text("Repo: $url", style = MaterialTheme.typography.bodySmall)
        Text(
            "Scan it with the pqvolt app on another device (Add repo > Scan QR). It is the same code as " +
                "`pqvolt mobile link` on a computer. That device still needs its own GitHub token, or the token below, for private repos.",
            Modifier.padding(vertical = 8.dp),
            style = MaterialTheme.typography.bodySmall,
        )
        Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Include this phone's token", Modifier.weight(1f))
            Switch(
                checked = withToken,
                onCheckedChange = { state.includeTokenInQr(it) },
                enabled = !state.busy,
                modifier = Modifier.testTag(INCLUDE_TOKEN_TAG),
            )
        }
        if (withToken) {
            Text(QR_TOKEN_WARNING, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(vertical = 4.dp))
        } else {
            Text("Off: the code holds the repo URL only (nothing secret). Turning it on asks for your fingerprint first.", style = MaterialTheme.typography.bodySmall)
        }
    }
}

/** [text] as a QR code: dark modules on white, whatever the theme (scanners need the contrast). */
@Composable
fun QrCode(text: String, modifier: Modifier = Modifier) {
    val matrix = remember(text) { QrEncoder.encode(text) }
    Canvas(modifier) {
        drawRect(Color.White)
        val n = matrix.width
        val cell = size.minDimension / n
        for (y in 0 until n) {
            for (x in 0 until n) {
                if (matrix[x, y]) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell, cell))
            }
        }
    }
}
