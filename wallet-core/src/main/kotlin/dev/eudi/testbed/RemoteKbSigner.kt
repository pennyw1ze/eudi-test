package dev.eudi.testbed

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.jca.JCAContext
import com.nimbusds.jose.util.Base64URL
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

/**
 * A JOSE signer for a key binding JWT whose private key lives in a *different* container.
 *
 * This is the one line of the pooling proxy that would, in an ordinary wallet, be a local
 * signature. Instead of signing, it forwards the key binding JWT's signing input (the
 * holder's proof of possession, carrying the verifier's nonce, the audience and the
 * `sd_hash`) to the user agent that holds the private key, and returns the signature that
 * agent produced. The private key never leaves the agent; the proxy only ever sees the
 * credential (public) and the finished signature.
 *
 * The SD-JWT library calls [sign] synchronously from inside presentation assembly, so the
 * HTTP round-trip is a blocking call on the JDK client. The agents are on the loopback
 * interface, so this is cheap.
 */
class RemoteKbSigner(
    private val agentBaseUrl: String,
    private val credentialId: String,
    private val http: HttpClient = sharedHttp,
    /** Called with the returned signature, so the proxy can record the round-trip in its trace. */
    private val onSigned: ((signature: String, signingInput: String) -> Unit)? = null,
) : JWSSigner {

    private val jcaContext = JCAContext()

    override fun supportedJWSAlgorithms(): MutableSet<JWSAlgorithm> = mutableSetOf(JWSAlgorithm.ES256)

    override fun getJCAContext(): JCAContext = jcaContext

    override fun sign(header: JWSHeader, signingInput: ByteArray): Base64URL {
        // The signing input is `base64url(header).base64url(payload)`, pure ASCII.
        val input = String(signingInput, Charsets.US_ASCII)
        val requestBody = buildJsonObject {
            put("credentialId", credentialId)
            put("signingInput", input)
        }.toString()

        val request = HttpRequest.newBuilder(URI.create("$agentBaseUrl/api/sign-kb"))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .timeout(Duration.ofSeconds(15))
            .POST(HttpRequest.BodyPublishers.ofString(requestBody))
            .build()

        val response = runCatching { http.send(request, HttpResponse.BodyHandlers.ofString()) }
            .getOrElse { error("User agent $agentBaseUrl unreachable for proof of possession: ${it.message}") }

        if (response.statusCode() !in 200..299) {
            error("User agent $agentBaseUrl refused to sign the proof of possession (HTTP ${response.statusCode()}): ${response.body()}")
        }

        val signature = runCatching {
            lenientJson.parseToJsonElement(response.body()).jsonObject["signature"]?.jsonPrimitive?.contentOrNull
        }.getOrNull()
            ?: error("User agent $agentBaseUrl returned no signature for the proof of possession")

        onSigned?.invoke(signature, input)
        return Base64URL.from(signature)
    }

    companion object {
        /** Reused across signatures; the agents are local, so one pooled client is plenty. */
        private val sharedHttp: HttpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build()
    }
}
