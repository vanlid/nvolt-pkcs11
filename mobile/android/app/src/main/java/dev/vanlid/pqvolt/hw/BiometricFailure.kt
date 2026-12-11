package dev.vanlid.pqvolt.hw

import androidx.biometric.BiometricPrompt

/**
 * A biometric prompt that did not authenticate. The message is ours and fixed
 * per [kind] (never the system errString), so it is safe to show and log.
 */
class BiometricFailure(val kind: Kind) : Exception(kind.message) {
    enum class Kind(val message: String) {
        CANCELLED("biometric: cancelled"),
        LOCKOUT("biometric: locked out, try again later or unlock the phone with its PIN"),
        NOT_ENROLLED("biometric: no strong biometric is enrolled on this phone"),
        UNAVAILABLE("biometric: sensor unavailable"),
        FAILED("biometric: authentication failed"),
        TIMEOUT("biometric: timed out waiting for the fingerprint"),
        /** App lock (rc1 A11): its prompt falls back to the screen lock, and there is none. */
        NO_CREDENTIAL("biometric: no screen lock (PIN, pattern or password) is set on this phone"),
    }

    companion object {
        fun fromPromptError(code: Int): BiometricFailure = BiometricFailure(
            when (code) {
                BiometricPrompt.ERROR_USER_CANCELED,
                BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                BiometricPrompt.ERROR_CANCELED,
                -> Kind.CANCELLED
                BiometricPrompt.ERROR_LOCKOUT,
                BiometricPrompt.ERROR_LOCKOUT_PERMANENT,
                -> Kind.LOCKOUT
                BiometricPrompt.ERROR_NO_BIOMETRICS -> Kind.NOT_ENROLLED
                BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL -> Kind.NO_CREDENTIAL
                BiometricPrompt.ERROR_HW_UNAVAILABLE,
                BiometricPrompt.ERROR_HW_NOT_PRESENT,
                -> Kind.UNAVAILABLE
                else -> Kind.FAILED
            },
        )
    }
}
