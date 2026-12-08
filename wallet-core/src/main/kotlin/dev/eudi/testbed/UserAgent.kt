package dev.eudi.testbed

import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.util.Base64URL
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.plugins.statuspages.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.serialization.json.*

/**
 * One colluding holder, as a standalone container.
 *
 * A user agent is a whole wallet cut down to one wallet unit. It can be issued its own
 * credential in the ordinary way — authenticating as its own subject, with its own device
 * key generated in its own emulated WSCD — and the private half of that key never leaves
 * this process. It then offers two things to a [PoolingProxy]:
 *
 *  - `GET  /api/contributions` — the credential it holds (public: the SD-JWT VC and the
 *    device *public* key), so the proxy can present it;
 *  - `POST /api/sign-kb` — a proof of possession: given the key binding JWT's signing input,
 *    it signs with the device *private* key and returns only the signature.
 *
 * This is the faithful shape of the pooling attack: the proxy holds the credentials and
 * drives the verifier, while each holder's device does nothing but sign when asked.
 */
class UserAgentServer(
    private val session: SessionLog = SessionLog(),
) {
    private val sink = TraceSink(session)
    private val crypto = CryptoSink(session)
    private val scanner = CryptoScanner(crypto)
    private val registry = Registry(crypto)
    private val issuanceService = IssuanceService(sink, scanner, registry)

    /** The single wallet unit this agent is. */
    private val unit: WalletUnit get() = registry.walletUnit(null)

    fun start() {
        val label = Env.agentLabel
        println()
        println("  EUDI pooling user agent '$label' listening on  ->  http://0.0.0.0:${Env.port}")
        println("      issuer   ${Env.issuerBase}")
        println("      session  ${session.info().directory}")
        println()
        Runtime.getRuntime().addShutdownHook(Thread { session.seal() })
        embeddedServer(Netty, port = Env.port, host = "0.0.0.0") { userAgent() }.start(wait = true)
    }

    private fun Application.userAgent() {
        install(ContentNegotiation) { json(lenientJson) }
        install(StatusPages) {
            exception<Throwable> { call, cause ->
                sink.error("user-agent", cause.message ?: cause.toString())
                call.respond(
                    HttpStatusCode.InternalServerError,
                    buildJsonObject { put("error", cause.message ?: cause.toString()) },
                )
            }
        }

        routing {
            route("/api") {
                get("/health") {
                    call.respond(
                        buildJsonObject {
                            put("status", "up")
                            put("role", "user")
                            put("label", Env.agentLabel)
                            put("credentials", unit.store.all().size)
                        },
                    )
                }

                /**
                 * Issue a credential to this agent in the ordinary OpenID4VCI way. The device
                 * key is generated here and its private half stays here; only the agent's own
                 * subject authenticates.
                 */
                post("/issue") {
                    val body = runCatching { call.receive<JsonObject>() }.getOrElse { buildJsonObject { } }
                    val username = body["username"]?.jsonPrimitive?.contentOrNull ?: Env.autoLoginUser
                    val result = issuanceService.issue(
                        IssuanceRequest(
                            credentialConfigurationId = body["credentialConfigurationId"]?.jsonPrimitive?.contentOrNull,
                            offerUri = body["offerUri"]?.jsonPrimitive?.contentOrNull,
                            autoLogin = true,
                            username = username,
                            password = body["password"]?.jsonPrimitive?.contentOrNull ?: Env.passwordFor(username) ?: Env.autoLoginPassword,
                            copies = body["copies"]?.jsonPrimitive?.intOrNull ?: 1,
                        ),
                    )
                    call.respond(result)
                }

                /**
                 * The credentials this agent will contribute to a pooled presentation: the
                 * raw SD-JWT VC and the device *public* key each is bound to. No private key
                 * is ever exposed here.
                 */
                get("/contributions") {
                    val contributions = unit.store.all()
                        .filter { it.format.contains("sd-jwt") || it.raw.contains('~') }
                        .map { credential ->
                            val publicKey = (unit.store.deviceKeyFor(credential.id) ?: unit.keys.deviceKey).toPublicJWK()
                            buildJsonObject {
                                put("credentialId", credential.id)
                                put("vct", readVct(credential.raw) ?: JsonNull.content)
                                put("raw", credential.raw)
                                put("deviceKeyJwk", lenientJson.parseToJsonElement(publicKey.toJSONString()))
                                put("deviceKeyThumbprint", publicKey.computeThumbprint().toString())
                            }
                        }
                    call.respond(buildJsonObject { put("label", Env.agentLabel); put("contributions", JsonArray(contributions)) })
                }

                /**
                 * Sign a key binding JWT (the holder's proof of possession) with the device
                 * private key. The proxy sends the signing input it assembled from the
                 * credential and the verifier's request; this agent authorises and signs.
                 */
                post("/sign-kb") {
                    val body = call.receive<JsonObject>()
                    val credentialId = body["credentialId"]?.jsonPrimitive?.contentOrNull
                        ?: error("'credentialId' is required")
                    val signingInput = body["signingInput"]?.jsonPrimitive?.contentOrNull
                        ?: error("'signingInput' is required")
                    call.respond(signProofOfPossession(credentialId, signingInput))
                }
            }
        }
    }

    /** Parse the key binding JWT's payload for the trace: nonce, audience and sd_hash. */
    private fun kbClaims(signingInput: String): JsonObject = runCatching {
        val payload = signingInput.split(".")[1]
        lenientJson.parseToJsonElement(String(Base64URL.from(payload).decode())).jsonObject
    }.getOrElse { buildJsonObject { } }

    private fun signProofOfPossession(credentialId: String, signingInput: String): JsonObject {
        val flowId = "pop-${credentialId.take(8)}"
        val claims = kbClaims(signingInput)
        val nonce = claims["nonce"]?.jsonPrimitive?.contentOrNull
        val audience = claims["aud"]?.jsonPrimitive?.contentOrNull

        // A real wallet authenticates the user before each signature. The agent models that
        // gate; with SIGN_CONSENT=manual it would block for an out-of-band approval, but the
        // default auto-approves so the experiment runs unattended.
        sink.step(
            flowId,
            "User agent '${Env.agentLabel}' ${if (Env.signConsentManual) "was asked to authorise" else "authorises"} a proof of " +
                "possession for credential $credentialId" + (nonce?.let { " over nonce $it" } ?: ""),
        )

        val privateKey = unit.store.deviceKeyFor(credentialId) ?: unit.keys.deviceKey
        val parts = signingInput.split(".")
        require(parts.size >= 2) { "signing input is not a JWS signing input" }
        val header = JWSHeader.parse(Base64URL.from(parts[0]))
        val signature = ECDSASigner(privateKey).sign(header, signingInput.toByteArray(Charsets.US_ASCII))

        crypto.record(
            flowId = flowId,
            operation = "sign",
            actor = "wallet",
            artifact = "Key binding JWT (proof of possession)",
            summary = "User agent '${Env.agentLabel}' signed a key binding JWT for a credential the pooling " +
                "proxy holds, with the device key whose private half never leaves this container",
            algorithm = "ES256",
            keys = listOf(privateKey.toPublicJWK().asDeviceKeyRef()),
            binds = buildMap {
                put("credential", credentialId)
                nonce?.let { put("nonce", it) }
                audience?.let { put("audience", it) }
                claims["sd_hash"]?.jsonPrimitive?.contentOrNull?.let { put("sd_hash", it) }
            },
            caveat = "The private key stays in this container; the proxy receives only this signature. In the " +
                "pooling attack this is exactly what a colluding holder does — contribute one signature so a " +
                "credential it does not physically hand over can still appear in someone else's presentation.",
            walletUnitId = unit.id,
        )

        return buildJsonObject {
            put("signature", signature.toString())
            put("deviceKeyThumbprint", privateKey.toPublicJWK().computeThumbprint().toString())
        }
    }

    /** A public [KeyRef] for a device key, matching the colouring the console trace uses. */
    private fun com.nimbusds.jose.jwk.ECKey.asDeviceKeyRef(): KeyRef = KeyRef(
        role = "device",
        thumbprint = computeThumbprint().toString(),
        kty = keyType.value,
        crv = curve.name,
        kid = keyID,
        storage = "software (JVM heap)",
    )
}

/** Entry point for `ROLE=user`. */
fun runUserAgent() = UserAgentServer().start()
