package dev.eudi.testbed

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.crypto.impl.ECDSA
import com.nimbusds.jose.jca.JCAContext
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.util.Base64URL
import java.security.Signature
import java.security.interfaces.ECPrivateKey

/**
 * A device key held somewhere the proxy cannot reach directly: another container, or a real
 * phone's Secure Element over a network. The proxy knows only the PUBLIC key and can ask the
 * device to sign bytes; the private key never leaves the device.
 *
 * The contract is deliberately the smallest thing a device must do: **sign the given bytes
 * with ECDSA/P-256/SHA-256 and return the raw DER signature** — exactly what Android's
 * `Signature.sign()` produces. All JOSE formatting (DER→concat transcoding for a key binding
 * JWT, DER passthrough for an OpenID4VCI proof) is done here on the host, so the on-device
 * signing oracle needs no JOSE code at all.
 */
interface RemoteDeviceKey {
    /** The device's public key — what a credential's `cnf` is bound to. */
    val publicKey: ECKey

    /** Security level the device reported (STRONGBOX / TEE / SOFTWARE), for the trace. */
    val securityLevel: String

    /** Sign [input] on the device; returns the raw DER ECDSA signature. Blocking. */
    fun signDer(input: ByteArray): ByteArray
}

/**
 * A software stand-in for a real device, used to test the whole issuance- and
 * presentation-delegation pipeline end to end without any phone. Signs locally with a
 * generated P-256 key, so it exercises exactly the same host code paths a real device does.
 */
class SoftwareDeviceKey(
    private val key: ECKey = ECKeyGenerator(Curve.P_256).keyID("sw-device-${System.nanoTime()}").generate(),
    override val securityLevel: String = "SOFTWARE",
) : RemoteDeviceKey {
    override val publicKey: ECKey = key.toPublicJWK()
    override fun signDer(input: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(key.toECPrivateKey() as ECPrivateKey)
            update(input)
            sign()
        }
}

/**
 * A JOSE signer for a key binding JWT whose signature comes from a [RemoteDeviceKey] as raw
 * DER. It transcodes DER→JOSE concat (R‖S) here, so the device returns the same raw signature
 * for both the issuance proof and the presentation key binding.
 */
class CallbackKbSigner(
    private val device: RemoteDeviceKey,
    private val onSigned: ((signingInput: String) -> Unit)? = null,
) : JWSSigner {
    private val ctx = JCAContext()
    override fun supportedJWSAlgorithms(): MutableSet<JWSAlgorithm> = mutableSetOf(JWSAlgorithm.ES256)
    override fun getJCAContext(): JCAContext = ctx
    override fun sign(header: JWSHeader, signingInput: ByteArray): Base64URL {
        val der = device.signDer(signingInput)
        val concat = ECDSA.transcodeSignatureToConcat(der, ECDSA.getSignatureByteArrayLength(JWSAlgorithm.ES256))
        onSigned?.invoke(String(signingInput, Charsets.US_ASCII))
        return Base64URL.encode(concat)
    }
}
