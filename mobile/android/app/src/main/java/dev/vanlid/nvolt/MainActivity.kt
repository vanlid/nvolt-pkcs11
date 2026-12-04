package dev.vanlid.nvolt

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.fragment.app.FragmentActivity

/**
 * Placeholder host. A FragmentActivity (not a plain ComponentActivity) so it
 * can host BiometricPrompt for [dev.vanlid.nvolt.hw.Biometric]; the Compose UI
 * replaces this content in task 3.
 */
class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme { Text("nvolt") } }
    }
}
