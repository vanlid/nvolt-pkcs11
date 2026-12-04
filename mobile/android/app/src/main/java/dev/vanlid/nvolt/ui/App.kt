package dev.vanlid.nvolt.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.vanlid.nvolt.AppState
import dev.vanlid.nvolt.Screen

/** The whole app: the current screen of [state]'s back stack, plus the message banner. */
@Composable
fun NvoltRoot(state: AppState) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp)) {
                val fatal = state.fatal
                if (fatal != null) {
                    HardwareErrorScreen(fatal)
                    return@Column
                }
                BackHandler(enabled = state.stack.size > 1) { state.back() }
                if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                state.message?.let { MessageBanner(it, state) }
                when (val s = state.screen) {
                    Screen.Repos -> ReposScreen(state)
                    Screen.Settings -> SettingsScreen(state)
                    is Screen.Repo -> ProjectsScreen(state, s)
                    is Screen.Envs -> EnvsScreen(state, s)
                    is Screen.Keys -> KeysScreen(state, s)
                    is Screen.Secret -> SecretScreen(state, s)
                    is Screen.Join -> JoinScreen(state, s)
                    is Screen.Grant -> GrantScreen(state, s)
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
            "nvolt keeps this phone's vault keys in StrongBox only and does not fall back to weaker storage.",
            Modifier.padding(top = 8.dp),
            style = MaterialTheme.typography.bodySmall,
        )
    }
}
