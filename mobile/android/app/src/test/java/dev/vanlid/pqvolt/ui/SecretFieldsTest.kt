package dev.vanlid.pqvolt.ui

import android.text.InputType
import android.view.View
import android.view.inputmethod.EditorInfo
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * rc2 fix "secret fields vs keyboard suggestions": every field that holds a
 * secret (add-secret value, New value, GitHub token) asks the IME for a
 * password keyboard with no suggestions, no autocorrect, no capitalization and
 * no personalized learning, and is marked as a password for autofill and
 * accessibility. Checked on the EditorInfo the focused field really hands to
 * the IME, so it covers what the keyboard sees, not only the source.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class SecretFieldsTest {
    @get:Rule
    val rule = createComposeRule()

    private lateinit var view: View

    private fun show(h: Harness): Harness {
        rule.setContent {
            view = LocalView.current
            NvoltRoot(h.state)
        }
        return h
    }

    private fun joined(): Harness {
        val h = Harness()
        h.ids.ids["acme_vault"] = MACHINE
        h.blobs.blobs["acme_vault"] = byteArrayOf(9, 9)
        h.client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        return h
    }

    private fun click(text: String) = rule.onNodeWithText(text).performClick()
    private fun field(label: String) = rule.onNode(hasSetTextAction() and hasText(label))

    /** Focuses the field and returns the EditorInfo its input session gives the IME. */
    private fun editorInfo(node: SemanticsNodeInteraction): EditorInfo {
        node.performClick()
        rule.waitForIdle()
        val info = EditorInfo()
        var connection: Any? = null
        rule.runOnUiThread { connection = view.onCreateInputConnection(info) }
        assertNotNull("focused field starts an input session", connection)
        return info
    }

    private fun assertSecretField(label: String) {
        val node = field(label)
        assertTrue("$label: password semantics", SemanticsProperties.Password in node.fetchSemanticsNode().config)
        val info = editorInfo(node)
        val type = info.inputType
        assertEquals("$label: text class", InputType.TYPE_CLASS_TEXT, type and InputType.TYPE_MASK_CLASS)
        assertEquals(
            "$label: password variation",
            InputType.TYPE_TEXT_VARIATION_PASSWORD,
            type and InputType.TYPE_MASK_VARIATION,
        )
        assertTrue("$label: no suggestions", type and InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS != 0)
        assertEquals("$label: no autocorrect", 0, type and InputType.TYPE_TEXT_FLAG_AUTO_CORRECT)
        assertEquals("$label: no auto-complete", 0, type and InputType.TYPE_TEXT_FLAG_AUTO_COMPLETE)
        val caps = InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS or InputType.TYPE_TEXT_FLAG_CAP_WORDS or
            InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
        assertEquals("$label: no capitalization", 0, type and caps)
        assertTrue(
            "$label: no personalized learning",
            info.imeOptions and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING != 0,
        )
    }

    @Test
    fun newValueFieldIsSecret() {
        show(joined())
        click("acme_vault"); click("web"); click("prod"); click("API_KEY")
        assertSecretField("New value")
    }

    @Test
    fun addSecretValueFieldIsSecret() {
        show(joined())
        click("acme_vault"); click("web"); click("prod"); click("Add secret")
        assertSecretField("Value")
    }

    @Test
    fun githubTokenFieldIsSecret() {
        show(joined())
        click("Settings")
        assertSecretField("GitHub token")
    }

    @Test
    fun hostTokenFieldIsSecret() {
        show(joined())
        rule.onNodeWithText("Repo URL").performTextInput("https://GitLab.com/acme/vault.git")
        rule.onNodeWithText("Add repo").performClick()
        assertSecretField("Host token")
    }

    @Test
    fun hardeningKeepsOtherBits() {
        val info = EditorInfo().apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            imeOptions = EditorInfo.IME_ACTION_DONE
        }
        hardenSecretEditorInfo(info)
        assertEquals(
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS,
            info.inputType,
        )
        assertEquals(EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING, info.imeOptions)
    }
}
