package dev.vanlid.pqvolt.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.vanlid.pqvolt.AppState

/** The repo's LICENSE, full text, bundled at build time (Gradle copyLicenseAsset), so it cannot drift. */
@Composable
fun LicenseScreen(state: AppState) {
    val context = LocalContext.current
    val text = remember { context.assets.open("LICENSE").bufferedReader().use { it.readText() } }
    Column {
        Header(state, "License")
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Text(text, Modifier.padding(vertical = 8.dp), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        }
    }
}
