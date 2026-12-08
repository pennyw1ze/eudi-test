package dev.eudi.testbed

import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.jwk.ECKey
import io.ktor.client.call.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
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
import io.ktor.server.websocket.*
import io.ktor.websocket.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.serialization.json.*
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import eu.europa.ec.eudi.openid4vp.*
import eu.europa.ec.eudi.openid4vp.dcql.CredentialQuery

/** One credential the proxy holds on behalf of a user agent, plus how to reach that agent to sign. */
data class RemoteContribution(
    val credentialId: String,
    val vct: String?,
    val raw: String,
    /** The device PUBLIC key JWK (JSON), written into the key binding header. */
    val deviceKeyJwk: String,
    val deviceKeyThumbprint: String,
    val agentBaseUrl: String,
    val agentLabel: String,
    /**
     * Set when the key lives on a device the host can call in-process (a software mock, or a
     * WebSocket-connected phone): the key binding is signed through this rather than over HTTP.
     */
    val device: RemoteDeviceKey? = null,
)

/**
 * The pooling proxy, as a standalone container.
 *
 * It holds the credentials of two (or more) different users — issued on, and bound to device
 * keys resident in, their own separate user-agent containers — and it alone talks to the
 * verifier. When the verifier asks for a combined presentation that no single user can
 * satisfy, the proxy answers each credential query with a credential it holds and, for the
 * proof of possession, forwards the key binding JWT's signing input to the user agent that
 * owns the key. Each agent signs with its own device private key and returns only the
 * signature; the proxy assembles one `vp_token` and authenticates to the verifier.
 *
 * The verifier sees a single wallet presenting several credentials over one nonce. Because
 * it binds credentials to a holder presentationally — one response, one nonce — it cannot
 * tell the key bindings were signed by two different devices held by two different people.
 * That is Attack A, realised as the distributed proxy architecture rather than in one process.
 */
class PoolingProxyServer(
    private val session: SessionLog = SessionLog(),
) {
    private val sink = TraceSink(session)
    private val crypto = CryptoSink(session)
    private val scanner = CryptoScanner(crypto)
    private val verifierDriver = VerifierDriver(sink)
    // The proxy acts as the wallet during issuance (its own DPoP, client attestation and
    // wallet-provider keys); only the credential's device key lives on the remote device.
    private val registry = Registry(crypto)
    private val issuanceService = IssuanceService(sink, scanner, registry)

    private val contributions = CopyOnWriteArrayList<RemoteContribution>()

    private val config = OpenId4VPConfig(
        vpFormatsSupported = VpFormatsSupported(sdJwtVc = VpFormatsSupported.SdJwtVc.HAIP),
        // The verifier signs its request with a certificate from its own test CA.
        supportedClientIdPrefixes = listOf(SupportedClientIdPrefix.X509SanDns { _ -> true }),
    )

    private fun verifierRef() = VerifierRef(
        id = "vrf-proxy",
        label = "Reference verifier",
        base = Env.verifierBase,
        intendedUseId = Env.verifierIntendedUseId,
    )

    fun start() {
        println()
        println("  EUDI pooling PROXY listening on  ->  http://0.0.0.0:${Env.port}")
        println("      verifier    ${Env.verifierBase}")
        println("      user agents ${Env.userAgents.joinToString(", ").ifBlank { "(none configured; enroll at runtime)" }}")
        println("      session     ${session.info().directory}")
        println()
        Runtime.getRuntime().addShutdownHook(Thread { session.seal() })
        embeddedServer(Netty, port = Env.port, host = "0.0.0.0") { proxy() }.start(wait = true)
    }

    private fun Application.proxy() {
        install(ContentNegotiation) { json(lenientJson) }
        install(WebSockets)
        install(StatusPages) {
            exception<Throwable> { call, cause ->
                sink.error("proxy", cause.message ?: cause.toString())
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
                            put("role", "proxy")
                            put("heldCredentials", contributions.size)
                        },
                    )
                }

                /** Pull the credentials a user agent is willing to contribute, and remember how to reach it. */
                post("/enroll") {
                    val body = runCatching { call.receive<JsonObject>() }.getOrElse { buildJsonObject { } }
                    val agentBase = (body["agentBaseUrl"]?.jsonPrimitive?.contentOrNull
                        ?: error("'agentBaseUrl' is required")).trimEnd('/')
                    call.respond(enroll(agentBase))
                }

                /** Convenience: enroll from every user agent named in USER_AGENTS. */
                post("/enroll-all") {
                    val results = Env.userAgents.map { enroll(it.trimEnd('/')) }
                    call.respond(buildJsonObject { put("agents", JsonArray(results)) })
                }

                get("/contributions") {
                    call.respond(
                        JsonArray(
                            contributions.map {
                                buildJsonObject {
                                    put("credentialId", it.credentialId)
                                    put("vct", it.vct ?: JsonNull.content)
                                    put("deviceKeyThumbprint", it.deviceKeyThumbprint)
                                    put("agent", it.agentLabel)
                                    put("agentBaseUrl", it.agentBaseUrl)
                                }
                            },
                        ),
                    )
                }

                /**
                 * Provision a credential bound to an in-process *software* device key, and hold
                 * it as a contribution. This exercises the full device-delegation pipeline — the
                 * host issues the credential binding it to a key it does not hold, and the key
                 * binding at presentation is signed through that key — without needing a phone.
                 * It is the reference path the WebSocket/real-device channel reuses.
                 */
                post("/provision-software-device") {
                    val body = runCatching { call.receive<JsonObject>() }.getOrElse { buildJsonObject { } }
                    val config = body["credentialConfigurationId"]?.jsonPrimitive?.contentOrNull
                        ?: error("'credentialConfigurationId' is required")
                    val username = body["username"]?.jsonPrimitive?.contentOrNull ?: Env.autoLoginUser
                    call.respond(provisionSoftwareDevice(config, username))
                }

                /** Run the pooled presentation: the attack itself. */
                post("/present/pooled") {
                    val body = runCatching { call.receive<JsonObject>() }.getOrElse { buildJsonObject { } }
                    val query = body["dcqlQuery"] as? JsonObject ?: twoCredentialDcql()
                    call.respond(presentPooled(query))
                }
            }

            /**
             * The channel a signing device (a phone, or the mock) dials in on. On register the
             * proxy provisions a credential bound to the device's key; thereafter every proof of
             * possession is signed over this socket. The device always dials out, so this works
             * over USB (adb reverse) and over the public internet alike.
             */
            webSocket("/ws/agent") {
                var deviceKey: WsDeviceKey? = null
                var credentialId: String? = null
                val outbox = Channel<String>(Channel.UNLIMITED)
                val sender = launch { for (text in outbox) send(Frame.Text(text)) }
                try {
                    for (frame in incoming) {
                        if (frame !is Frame.Text) continue
                        val msg = runCatching { lenientJson.parseToJsonElement(frame.readText()).jsonObject }.getOrNull() ?: continue
                        when (msg["type"]?.jsonPrimitive?.contentOrNull) {
                            "register" -> {
                                val pub = ECKey.parse((msg["publicKeyJwk"] as JsonObject).toString())
                                val level = msg["securityLevel"]?.jsonPrimitive?.contentOrNull ?: "UNKNOWN"
                                val label = msg["label"]?.jsonPrimitive?.contentOrNull ?: "device"
                                val config = msg["credentialConfigurationId"]?.jsonPrimitive?.contentOrNull
                                    ?: error("register must carry credentialConfigurationId")
                                val username = msg["username"]?.jsonPrimitive?.contentOrNull ?: Env.autoLoginUser
                                val dk = WsDeviceKey(pub, level, label) { outbox.trySend(it) }
                                deviceKey = dk
                                sink.step("ws", "Device '$label' ($level) connected; key ${pub.computeThumbprint()}")
                                // Provision off the read loop, so the proof-signing round-trips this
                                // issuance needs are read back here and not deadlocked.
                                launch {
                                    try {
                                        val c = provisionDevice(dk, config, username, "ws-device://${pub.computeThumbprint()}", label)
                                        credentialId = c.credentialId
                                        outbox.trySend(
                                            buildJsonObject {
                                                put("type", "provisioned"); put("credentialId", c.credentialId); put("vct", c.vct ?: JsonNull.content)
                                            }.toString(),
                                        )
                                    } catch (failure: Exception) {
                                        outbox.trySend(buildJsonObject { put("type", "error"); put("message", failure.message ?: "provision failed") }.toString())
                                    }
                                }
                            }
                            "signed" -> {
                                val reqId = msg["reqId"]?.jsonPrimitive?.contentOrNull ?: continue
                                val der = msg["signatureDer"]?.jsonPrimitive?.contentOrNull
                                if (der != null) deviceKey?.complete(reqId, Base64.getDecoder().decode(der))
                                else deviceKey?.fail(reqId, msg["error"]?.jsonPrimitive?.contentOrNull ?: "device signing error")
                            }
                        }
                    }
                } finally {
                    deviceKey?.failAll("device disconnected")
                    credentialId?.let { id -> contributions.removeAll { it.credentialId == id } }
                    outbox.close()
                    sender.cancel()
                    sink.step("ws", "Device '${deviceKey?.label ?: "?"}' disconnected")
                }
            }
        }
    }

    private suspend fun enroll(agentBase: String): JsonObject {
        val client = plainHttpClient()
        try {
            val text = client.get("$agentBase/api/contributions") { accept(ContentType.Application.Json) }.bodyAsText()
            val obj = lenientJson.parseToJsonElement(text).jsonObject
            val label = obj["label"]?.jsonPrimitive?.contentOrNull ?: agentBase
            val list = obj["contributions"]?.jsonArray ?: JsonArray(emptyList())
            var added = 0
            for (element in list) {
                val c = element.jsonObject
                val credentialId = c["credentialId"]?.jsonPrimitive?.contentOrNull ?: continue
                if (contributions.any { it.credentialId == credentialId && it.agentBaseUrl == agentBase }) continue
                contributions.add(
                    RemoteContribution(
                        credentialId = credentialId,
                        vct = c["vct"]?.jsonPrimitive?.contentOrNull,
                        raw = c["raw"]?.jsonPrimitive?.contentOrNull ?: continue,
                        deviceKeyJwk = (c["deviceKeyJwk"] as? JsonObject)?.toString() ?: continue,
                        deviceKeyThumbprint = c["deviceKeyThumbprint"]?.jsonPrimitive?.contentOrNull ?: "",
                        agentBaseUrl = agentBase,
                        agentLabel = label,
                    ),
                )
                added++
            }
            sink.step("enroll", "Proxy enrolled $added credential(s) from user agent '$label' ($agentBase)")
            return buildJsonObject {
                put("agent", label)
                put("agentBaseUrl", agentBase)
                put("enrolled", added)
                put("heldCredentials", contributions.size)
            }
        } finally {
            client.close()
        }
    }

    /**
     * Issue a credential bound to a device key the proxy does not hold (the proof is signed on
     * the device, the key attestation is host-minted over its public key), and hold it as a
     * contribution. Shared by the software-device test path and the WebSocket device channel.
     */
    private suspend fun provisionDevice(
        device: RemoteDeviceKey,
        config: String,
        username: String,
        agentBaseUrl: String,
        label: String,
    ): RemoteContribution {
        sink.step(
            "provision",
            "Provisioning a credential ($config) as '$username', bound to '$label' — a device key the " +
                "proxy does not hold (${device.securityLevel})",
        )
        val result = issuanceService.issue(
            IssuanceRequest(
                credentialConfigurationId = config,
                autoLogin = true,
                username = username,
                password = Env.passwordFor(username) ?: Env.autoLoginPassword,
            ),
            deviceKey = device,
        )
        if (result.status != "issued") error("device-bound issuance failed: ${result.error ?: result.status}")
        val cred = result.credentials.firstOrNull() ?: error("issuance returned no credential")

        val contribution = RemoteContribution(
            credentialId = cred.id,
            vct = readVct(cred.raw),
            raw = cred.raw,
            deviceKeyJwk = device.publicKey.toJSONString(),
            deviceKeyThumbprint = device.publicKey.computeThumbprint().toString(),
            agentBaseUrl = agentBaseUrl,
            agentLabel = label,
            device = device,
        )
        contributions.add(contribution)
        return contribution
    }

    private suspend fun provisionSoftwareDevice(config: String, username: String): JsonObject {
        val device = SoftwareDeviceKey()
        val contribution = provisionDevice(
            device = device,
            config = config,
            username = username,
            agentBaseUrl = "software-device://${device.securityLevel}/${device.publicKey.computeThumbprint()}",
            label = "software device ($username, ${device.securityLevel})",
        )
        return buildJsonObject {
            put("provisioned", true)
            put("credentialId", contribution.credentialId)
            put("vct", contribution.vct ?: JsonNull.content)
            put("deviceKeyThumbprint", contribution.deviceKeyThumbprint)
            put("securityLevel", device.securityLevel)
            put("heldCredentials", contributions.size)
        }
    }

    private suspend fun presentPooled(query: JsonObject): JsonObject {
        val flowId = "vp-${UUID.randomUUID().toString().take(8)}"
        val verifierRef = verifierRef()

        if (contributions.isEmpty()) error("The proxy holds no credentials; enroll at least two user agents first")
        val distinctAgents = contributions.map { it.agentBaseUrl }.distinct().size

        sink.step(
            flowId,
            "Starting DISTRIBUTED POOLED OpenID4VP presentation to '${verifierRef.label}'. The proxy holds " +
                "${contributions.size} credential(s) from $distinctAgents user agent(s) and will relay each " +
                "proof of possession to the agent that holds the key",
        )

        val client = tracedHttpClient(flowId, sink, scanner = scanner)
        try {
            val nonce = UUID.randomUUID().toString()
            val transaction = verifierDriver.initTransaction(client, flowId, query, nonce, verifierRef)
            val requestUri = verifierDriver.authorizationRequestUri(transaction)

            sink.step(flowId, "Proxy received an authorisation request by reference")
            val openId4Vp = OpenId4Vp.overRedirects(config, client)

            val resolved = when (val resolution = openId4Vp.resolveRequestUri(requestUri)) {
                is Resolution.Success -> resolution.requestObject
                is Resolution.Invalid -> error("Proxy rejected the verifier's request: ${resolution.error}")
            }

            val credentialQueries = resolved.query.credentials.value
            if (credentialQueries.isEmpty()) error("The verifier's DCQL query contains no credential queries")

            // Each credential query's proof of possession is produced by a different holder, so
            // they are requested concurrently: with two phones the two hardware signatures happen
            // in parallel rather than one after the other, which is what a genuine pool of two
            // devices would also do. Dispatchers.IO because each device sign blocks on a round-trip.
            val answered = coroutineScope {
                credentialQueries.map { credentialQuery ->
                    async(Dispatchers.IO) {
                        if (credentialQuery.format.value.contains("mdoc")) {
                            error("Credential query '${credentialQuery.id.value}' asks for mso_mdoc; the proxy presents SD-JWT VC only")
                        }
                        val wantedVcts = credentialQuery.vcts()
                        val contribution = contributions.firstOrNull { it.vct != null && it.vct in wantedVcts }
                            ?: contributions.firstOrNull { wantedVcts.isEmpty() }
                            ?: error(
                                "No enrolled credential answers query '${credentialQuery.id.value}'" +
                                    (wantedVcts.firstOrNull()?.let { " (vct $it)" } ?: ""),
                            )
                        val requestedPaths = credentialQuery.claims.orEmpty().map { it.path }

                        sink.step(
                            flowId,
                            "Proxy routes query '${credentialQuery.id.value}'" +
                                (wantedVcts.firstOrNull()?.let { " ($it)" } ?: "") +
                                " to agent '${contribution.agentLabel}', which holds a matching credential",
                        )

                        val publicKey = ECKey.parse(contribution.deviceKeyJwk)
                        val storage = contribution.device?.let { "${it.securityLevel} (remote device)" } ?: "software (JVM heap, remote container)"
                        fun recordPoP(signatureNote: String) {
                            crypto.record(
                                flowId = flowId,
                                operation = "sign",
                                actor = "wallet",
                                artifact = "Key binding JWT for query '${credentialQuery.id.value}'",
                                summary = "Holder '${contribution.agentLabel}' signed the proof of possession and returned " +
                                    "it to the proxy; the device private key never left the holder",
                                algorithm = "ES256",
                                keys = listOf(
                                    KeyRef(
                                        role = "device",
                                        thumbprint = contribution.deviceKeyThumbprint,
                                        kty = publicKey.keyType.value,
                                        crv = publicKey.curve.name,
                                        kid = publicKey.keyID,
                                        storage = storage,
                                    ),
                                ),
                                binds = mapOf(
                                    "credential" to contribution.credentialId,
                                    "nonce" to resolved.nonce,
                                    "audience" to resolved.client.id.clientId,
                                    "held by" to contribution.agentLabel,
                                    "signature" to signatureNote,
                                ),
                                caveat = "This key binding was signed by a different holder — a different device, a " +
                                    "different person — than the one signing the other credential in this same vp_token. " +
                                    "The verifier binds credentials to a holder presentationally, so it cannot detect it.",
                                walletUnitId = contribution.agentLabel,
                            )
                        }

                        val signer: JWSSigner = if (contribution.device != null) {
                            CallbackKbSigner(contribution.device) { _ -> recordPoP("signed on device (${contribution.device.securityLevel})") }
                        } else {
                            RemoteKbSigner(contribution.agentBaseUrl, contribution.credentialId) { signature, _ -> recordPoP(signature.take(24) + "…") }
                        }

                        val vpToken = buildKbSdJwtPresentation(
                            kbSigner = signer,
                            kbPublicKey = publicKey,
                            raw = contribution.raw,
                            requestedPaths = requestedPaths,
                            audience = resolved.client.id.clientId,
                            nonce = resolved.nonce,
                        )
                        Triple(credentialQuery, contribution, vpToken)
                    }
                }.awaitAll()
            }

            sink.step(
                flowId,
                "Proxy posts one vp_token with ${answered.size} credential(s) pooled across $distinctAgents agent(s)",
            )

            val consensus = Consensus.PositiveConsensus(
                VerifiablePresentations(
                    answered.associate { (q, _, vp) -> q.id to listOf(VerifiablePresentation.Generic(vp)) },
                ),
            )

            val outcome = openId4Vp.dispatch(resolved, consensus, encryptionParameters = null)
            sink.step(flowId, "Verifier responded: $outcome", actor = "verifier")
            val accepted = outcome !is DispatchOutcome.VerifierResponse.Rejected

            crypto.record(
                flowId = flowId,
                operation = "verify",
                actor = "verifier",
                artifact = "Verifiable presentation",
                summary = if (accepted) {
                    "Verifier ACCEPTED the pooled presentation: the issuer signatures, the disclosed-claim digests " +
                        "and every key binding checked out — though the ${answered.size} credentials were signed by " +
                        "$distinctAgents device keys in $distinctAgents separate user agents (Attack A, distributed)"
                } else {
                    "Verifier rejected the presentation"
                },
                binds = mapOf("pooled across agents" to distinctAgents.toString()),
                walletUnitId = "proxy",
            )

            val walletResponse = runCatching {
                verifierDriver.walletResponse(client, flowId, transaction.transactionId, verifierRef)
            }.getOrNull()

            return buildJsonObject {
                put("flowId", flowId)
                put("status", if (accepted) "presented" else "rejected")
                put("pooled", distinctAgents > 1)
                put("agentsPooled", distinctAgents)
                put("authorizationRequestUri", requestUri)
                put("transactionId", transaction.transactionId)
                put(
                    "contributions",
                    JsonArray(
                        answered.map { (q, c, _) ->
                            buildJsonObject {
                                put("queryId", q.id.value)
                                put("vct", c.vct ?: JsonNull.content)
                                put("agent", c.agentLabel)
                                put("deviceKeyThumbprint", c.deviceKeyThumbprint)
                            }
                        },
                    ),
                )
                walletResponse?.let { put("walletResponse", it) }
                if (!accepted) put("error", "The verifier rejected the pooled vp_token")
            }
        } finally {
            client.close()
        }
    }

    /** The vct values a credential query asks for, read from its DCQL meta. */
    private fun CredentialQuery.vcts(): List<String> =
        (meta?.get("vct_values") as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            .orEmpty()

    companion object {
        /**
         * The combined request that makes pooling necessary: a PID claim and a degree claim,
         * both required, so no single holder can satisfy it alone. Mirrors the query used in
         * the in-process reproduction and the paper's functional-reproduction setup.
         */
        fun twoCredentialDcql(): JsonObject = buildJsonObject {
            putJsonArray("credentials") {
                addJsonObject {
                    put("id", "pid")
                    put("format", "dc+sd-jwt")
                    putJsonObject("meta") { putJsonArray("vct_values") { add("urn:eudi:pid:1") } }
                    putJsonArray("claims") { addJsonObject { putJsonArray("path") { add("birthdate") } } }
                }
                addJsonObject {
                    put("id", "degree")
                    put("format", "dc+sd-jwt")
                    putJsonObject("meta") { putJsonArray("vct_values") { add("urn:eu.europa.ec.eudi:learning:credential:1") } }
                    putJsonArray("claims") { addJsonObject { putJsonArray("path") { add("date_of_issuance") } } }
                }
            }
            putJsonArray("credential_sets") {
                addJsonObject {
                    putJsonArray("options") { addJsonArray { add("pid"); add("degree") } }
                    put("required", true)
                }
            }
        }
    }
}

/** Entry point for `ROLE=proxy`. */
fun runPoolingProxy() = PoolingProxyServer().start()
