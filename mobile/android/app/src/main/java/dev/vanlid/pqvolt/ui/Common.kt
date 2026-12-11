package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.BuildConfig
import dev.vanlid.pqvolt.UiMessage

/** D1: the dev family (dev.vanlid.pqvolt.dev) marks every title bar with DEV; tests provide either value. */
val LocalDevFamily = staticCompositionLocalOf { BuildConfig.DEV_FAMILY }
const val DEV_MARKER_TAG = "devMarker"

@Composable
fun Header(state: AppState, title: String, subtitle: String? = null, subtitleContent: (@Composable () -> Unit)? = null) {
    val repo = state.headerRepo
    Row(Modifier.fillMaxWidth(), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
        if (state.stack.size > 1) TextButton(onClick = { state.back() }) { Text("Back") }
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Text(title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f, fill = false))
                if (LocalDevFamily.current) DevMarker()
            }
            if (subtitleContent != null) subtitleContent() else if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall)
            if (repo != null) unpushedHint(state.unpushedCount(repo))?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            }
        }
        if (repo != null) GitActions(state, repo)
    }
}

/** Header hint under the subtitle; null when nothing waits for Push. */
fun unpushedHint(count: Int): String? = when {
    count > 0 -> "$count local change(s) not pushed"
    count == AppState.UNPUSHED_UNKNOWN -> "Local changes not pushed"
    else -> null
}

/**
 * Sync (always) and Push (only with local changes) on the screens below the
 * repo screen: the repo screen's own actions, same messages, disabled while busy.
 */
@Composable
private fun GitActions(state: AppState, repo: String) {
    TextButton(
        onClick = { state.sync(repo) },
        enabled = !state.busy,
        modifier = Modifier.testTag(HEADER_SYNC_TAG),
    ) { Text("Sync", maxLines = 1, softWrap = false) }
    if (state.unpushedCount(repo) != 0) {
        TextButton(
            onClick = { state.push(repo) },
            enabled = !state.busy,
            modifier = Modifier.testTag(HEADER_PUSH_TAG),
        ) { Text("Push", maxLines = 1, softWrap = false) }
    }
}

const val HEADER_SYNC_TAG = "headerSync"
const val REVIEW_VAULT_ID_TAG = "reviewVaultIDButton"
const val HEADER_PUSH_TAG = "headerPush"

@Composable
fun ActionRow(content: @Composable () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) { content() }
}

@Composable
fun <T> ItemList(items: List<T>, label: (T) -> String, detail: (T) -> String? = { null }, onClick: (T) -> Unit) {
    LazyColumn(Modifier.fillMaxWidth()) {
        items(items) { item ->
            Column(Modifier.fillMaxWidth().clickable { onClick(item) }.padding(vertical = 12.dp)) {
                Text(label(item), style = MaterialTheme.typography.bodyLarge)
                detail(item)?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            }
            HorizontalDivider()
        }
    }
}

/**
 * Machines removed from the env without a key rotation: they still know the old key.
 * [onRotate] (null: no button) rotates it now (Rotate key, 25.3).
 */
@Composable
fun RotationPendingBanner(ids: List<String>, enabled: Boolean = true, onRotate: (() -> Unit)? = null) {
    if (ids.isEmpty()) return
    Card(
        Modifier.fillMaxWidth().padding(vertical = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Column(Modifier.padding(12.dp)) {
            Text(
                "Rotation pending: ${ids.joinToString(", ")}. They were removed without a key rotation and can still " +
                    "decrypt this environment with the old key until it is rotated.",
            )
            if (onRotate != null) {
                TextButton(onClick = onRotate, enabled = enabled) { Text("Rotate key now") }
            }
        }
    }
}

const val REWRITE_REPO_TAG = "rewriteRepo"

/** Reviews a rewritten remote history: the repo, the branch, the commits that disappeared and what accepting discards. */
@Composable
fun RewriteDialog(state: AppState) {
    val (repoId, info) = state.pendingRewrite ?: return
    AlertDialog(
        onDismissRequest = { state.cancelRewrite() },
        title = { Text("Review rewrite") },
        text = {
            Column {
                // Review 25.4 D-N2: accepting discards local changes of this repo: name it.
                Text("Repo $repoId", Modifier.testTag(REWRITE_REPO_TAG))
                Text("Branch ${info.branch}")
                Text("Commits no longer on the remote", Modifier.padding(top = 8.dp), style = MaterialTheme.typography.titleSmall)
                if (info.dropped.isEmpty()) Text("None") else info.dropped.forEach { Text(it) }
                info.discardText?.let {
                    Text(it, Modifier.padding(top = 8.dp), color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = { TextButton(onClick = { state.acceptRewrite() }) { Text("Accept rewritten history") } },
        dismissButton = { TextButton(onClick = { state.cancelRewrite() }) { Text("Cancel") } },
    )
}

/** Errors, info and the sync-conflict way out (discard confirmed in place). */
@Composable
fun MessageBanner(msg: UiMessage, state: AppState) {
    val colors = when (msg.kind) {
        UiMessage.Kind.INFO -> CardDefaults.cardColors()
        else -> CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
    }
    var confirming by remember(msg) { mutableStateOf(false) }
    Card(Modifier.fillMaxWidth().padding(vertical = 8.dp), colors = colors) {
        Column(Modifier.padding(12.dp)) {
            Text(msg.text)
            val repo = msg.repoId
            ActionRow {
                if (msg.kind == UiMessage.Kind.CONFLICT && repo != null) {
                    if (confirming) {
                        Text("Discard all unpushed changes in $repo?", Modifier.weight(1f))
                        TextButton(onClick = { state.discardLocal(repo) }) { Text("Yes, discard") }
                        TextButton(onClick = { confirming = false }) { Text("Cancel") }
                    } else {
                        TextButton(onClick = { confirming = true }) { Text("Discard local changes") }
                    }
                }
                if (msg.kind == UiMessage.Kind.REWRITTEN && repo != null) {
                    TextButton(onClick = { state.reviewRewrite(repo) }, enabled = !state.busy) { Text("Review rewrite") }
                }
                if (msg.kind == UiMessage.Kind.NOT_TRUSTED && repo != null) {
                    TextButton(
                        onClick = { state.reviewVaultId(repo) },
                        enabled = !state.busy,
                        modifier = Modifier.testTag(REVIEW_VAULT_ID_TAG),
                    ) { Text("Review vault ID") }
                }
                val pushRepo = msg.pushRepo
                if (pushRepo != null && !confirming) {
                    TextButton(onClick = { state.push(pushRepo) }, enabled = !state.busy) { Text("Push now") }
                }
                if (!confirming) TextButton(onClick = { state.dismissMessage() }) { Text("OK") }
            }
        }
    }
}

/** The dev family's title-bar marker (D1). */
@Composable
private fun DevMarker() {
    Text(
        "DEV",
        Modifier.padding(start = 8.dp)
            .background(Color(0xFFFFB020), RoundedCornerShape(4.dp))
            .padding(horizontal = 6.dp, vertical = 1.dp)
            .testTag(DEV_MARKER_TAG),
        color = Color(0xFF16233F),
        style = MaterialTheme.typography.labelMedium,
        fontWeight = FontWeight.Bold,
    )
}
