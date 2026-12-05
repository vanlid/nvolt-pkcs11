package dev.vanlid.pqvolt.hw

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

/** P-256 helpers for the core's 65-byte uncompressed ephemeral points. */
object P256 {
    const val POINT_LEN = 65

    private val params: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
    }

    // FIPS 186-4 D.1.2.3: p and b of P-256 (a = -3).
    private val P = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
    private val B = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)

    /**
     * Parses `0x04 || X || Y` into a public key, rejecting anything that is
     * not a point on P-256 (invalid-curve points must never reach the
     * hardware key).
     */
    fun publicKeyFromPoint(point: ByteArray): ECPublicKey {
        require(point.size == POINT_LEN && point[0] == 4.toByte()) { "not an uncompressed P-256 point" }
        val x = BigInteger(1, point.copyOfRange(1, 33))
        val y = BigInteger(1, point.copyOfRange(33, 65))
        require(x < P && y < P) { "P-256 point coordinate out of range" }
        val lhs = y.modPow(BigInteger.valueOf(2), P)
        val rhs = x.modPow(BigInteger.valueOf(3), P).subtract(x.multiply(BigInteger.valueOf(3))).add(B).mod(P)
        require(lhs == rhs) { "point is not on P-256" }
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), params)) as ECPublicKey
    }
}
