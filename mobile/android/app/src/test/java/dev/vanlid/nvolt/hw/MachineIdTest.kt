package dev.vanlid.nvolt.hw

import org.junit.Assert.assertEquals
import org.junit.Test

class MachineIdTest {
    @Test
    fun prefixPlusFirst8HexOfSha256() {
        // sha256("abc") = ba7816bf8f01cfea...
        assertEquals("wvanl-pixel-ba7816bf", MachineId.fromPublicDer("abc".toByteArray()))
    }

    @Test
    fun lowercaseHex() {
        // sha256("") = e3b0c44298fc1c14...
        assertEquals("wvanl-pixel-e3b0c442", MachineId.fromPublicDer(ByteArray(0)))
    }

    @Test
    fun hostname() {
        assertEquals("Pixel", MachineId.HOSTNAME)
    }
}
