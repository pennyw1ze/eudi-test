package dev.eudi.testbed

import com.nimbusds.jose.jwk.ECKey
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * A device key reachable only over a WebSocket the device opened to the proxy.
 *
 * The private key lives on the device (a phone's StrongBox/TEE, or a mock). To sign, the
 * proxy sends the signing input over the socket and blocks until the device sends the raw DER
 * signature back. The device dials the proxy (not the other way round), which is both the
 * realistic topology — a colluding phone behind carrier NAT cannot accept inbound — and what
 * lets the same code work over USB (`adb reverse`) and over the public internet (`wss://`).
 *
 * [signDer] is deliberately blocking: it is called from the synchronous JOSE signer during
 * presentation and from the issuance proof signer, both on a request coroutine distinct from
 * the socket's read loop, so blocking here never stalls the loop that completes the reply.
 */
class WsDeviceKey(
    override val publicKey: ECKey,
    override val securityLevel: String,
    val label: String,
    private val timeoutSeconds: Long = 20,
    /** Hands a text frame to the socket's outbound queue; never blocks. */
    private val enqueue: (String) -> Unit,
) : RemoteDeviceKey {

    private val pending = ConcurrentHashMap<String, CompletableFuture<ByteArray>>()

    override fun signDer(input: ByteArray): ByteArray {
        val reqId = UUID.randomUUID().toString()
        val future = CompletableFuture<ByteArray>()
        pending[reqId] = future
        enqueue(
            buildJsonObject {
                put("type", "sign")
                put("reqId", reqId)
                // url-safe base64 of the exact bytes to sign, so nothing is lost on the wire.
                put("signingInput", Base64.getUrlEncoder().withoutPadding().encodeToString(input))
            }.toString(),
        )
        return try {
            future.get(timeoutSeconds, TimeUnit.SECONDS)
        } catch (failure: Exception) {
            pending.remove(reqId)
            throw RuntimeException("device '$label' did not return a signature in time: ${failure.message}")
        }
    }

    /** Called from the socket read loop when the device returns a signature. */
    fun complete(reqId: String, signatureDer: ByteArray) {
        pending.remove(reqId)?.complete(signatureDer)
    }

    /** Called from the socket read loop when the device reports a signing error. */
    fun fail(reqId: String, message: String) {
        pending.remove(reqId)?.completeExceptionally(RuntimeException(message))
    }

    /** Called when the socket closes: unblock anything still waiting. */
    fun failAll(message: String) {
        pending.values.forEach { it.completeExceptionally(RuntimeException(message)) }
        pending.clear()
    }
}
