package dev.vanlid.pqvolt.hw

import androidx.biometric.BiometricPrompt
import org.junit.Assert.assertEquals
import org.junit.Test

class BiometricFailureTest {
    @Test
    fun mapsPromptErrors() {
        val cases = mapOf(
            BiometricPrompt.ERROR_USER_CANCELED to BiometricFailure.Kind.CANCELLED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON to BiometricFailure.Kind.CANCELLED,
            BiometricPrompt.ERROR_CANCELED to BiometricFailure.Kind.CANCELLED,
            BiometricPrompt.ERROR_LOCKOUT to BiometricFailure.Kind.LOCKOUT,
            BiometricPrompt.ERROR_LOCKOUT_PERMANENT to BiometricFailure.Kind.LOCKOUT,
            BiometricPrompt.ERROR_NO_BIOMETRICS to BiometricFailure.Kind.NOT_ENROLLED,
            BiometricPrompt.ERROR_HW_UNAVAILABLE to BiometricFailure.Kind.UNAVAILABLE,
            BiometricPrompt.ERROR_HW_NOT_PRESENT to BiometricFailure.Kind.UNAVAILABLE,
            BiometricPrompt.ERROR_TIMEOUT to BiometricFailure.Kind.FAILED,
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL to BiometricFailure.Kind.NO_CREDENTIAL,
        )
        for ((code, kind) in cases) {
            assertEquals("code $code", kind, BiometricFailure.fromPromptError(code).kind)
        }
    }

    @Test
    fun messageIsStableAndNonSecret() {
        // The prompt's own errString is not used: the message is ours, fixed per kind.
        val f = BiometricFailure.fromPromptError(BiometricPrompt.ERROR_LOCKOUT)
        assertEquals("biometric: locked out, try again later or unlock the phone with its PIN", f.message)
    }
}
