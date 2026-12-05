package dev.vanlid.pqvolt.hw

/**
 * StrongBox is missing or refused a key. The app maps this to an error
 * screen: keys are hardware-locked only, there is no TEE/software fallback.
 */
class HardwareUnavailable(message: String, cause: Throwable? = null) : Exception(message, cause)
