package dev.vanlid.pqvolt.ui

import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation

/**
 * Keyboard options of every field that holds a secret (a value, the GitHub
 * token): a password keyboard (TYPE_TEXT_VARIATION_PASSWORD, which IMEs treat
 * as no suggestions, no learning), no autocorrect, no capitalization.
 * rc2 fix "secret fields vs keyboard suggestions": the value field used the
 * plain text keyboard, so the suggestion strip showed the masked value.
 */
val SecretKeyboardOptions = KeyboardOptions(
    capitalization = KeyboardCapitalization.None,
    autoCorrectEnabled = false,
    keyboardType = KeyboardType.Password,
    imeAction = ImeAction.Default,
)

/**
 * What a secret field adds to the EditorInfo Compose filled in: no
 * suggestions and no personalized learning (the IME's incognito mode), stated
 * explicitly instead of relying on each IME's reading of the password variation.
 */
fun hardenSecretEditorInfo(info: EditorInfo) {
    info.imeOptions = info.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
    if (info.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT) {
        info.inputType = info.inputType or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
    }
}

/**
 * The only text field for secrets: always masked, [SecretKeyboardOptions],
 * password semantics (autofill/password managers treat it as sensitive; the
 * window also excludes itself from autofill, see MainActivity), and
 * [hardenSecretEditorInfo] applied to every input session it starts.
 * scripts/check-secret-fields.sh fails when a secret field bypasses it.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun SecretTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    singleLine: Boolean = false,
) {
    InterceptPlatformTextInput(
        interceptor = { request, nextHandler ->
            nextHandler.startInputMethod(object : PlatformTextInputMethodRequest by request {
                override fun createInputConnection(outAttributes: EditorInfo): InputConnection {
                    val connection = request.createInputConnection(outAttributes)
                    hardenSecretEditorInfo(outAttributes)
                    return connection
                }
            })
        },
    ) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            label = { Text(label) },
            singleLine = singleLine,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = SecretKeyboardOptions,
            modifier = modifier.semantics { password() },
        )
    }
}
