package dev.eudi.testbed

import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.SignedJWT
import eu.europa.ec.eudi.openid4vci.KeyAttestationJWT
import eu.europa.ec.eudi.openid4vp.Consensus
import eu.europa.ec.eudi.openid4vp.DispatchOutcome
import eu.europa.ec.eudi.openid4vp.OpenId4VPConfig
import eu.europa.ec.eudi.openid4vp.OpenId4Vp
import eu.europa.ec.eudi.openid4vp.Resolution
import eu.europa.ec.eudi.openid4vp.SupportedClientIdPrefix
import eu.europa.ec.eudi.openid4vp.VerifiablePresentation
import eu.europa.ec.eudi.openid4vp.VerifiablePresentations
import eu.europa.ec.eudi.openid4vp.VpFormatsSupported
import eu.europa.ec.eudi.openid4vp.dcql.CredentialQuery
import io.ktor.http.ContentType
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.install
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.netty.NettyApplicationEngine
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonArray
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Device binding for a batch whose keys a WSCD generates and whose KA the Wallet Provider
 * signs: the issuance path of CRESTA's realistic test. The desktop wallet app never holds a
 * private device key.
 */
interface WscdBinding {
    val label: String

    /** Generates [n] device keys in the WSCD, under its attest key; their public halves, in order. */
    fun newKeys(n: Int): List<ECKey>

    /** The Wallet Provider's KA over [keys], carrying the issuer's [nonce]. */
    fun keyAttestation(keys: List<ECKey>, nonce: String?, status: KeyStorageStatusEntry): KeyAttestationJWT

    /** Signs [input] with [key] inside the WSCD; raw DER. */
    fun signDer(key: ECKey, input: ByteArray): ByteArray
}

/** The i-th copy of a batch, with the WSCD key it is bound to. */
data class HeldCopy(
    val index: Int,
    val configurationId: String,
    val vct: String?,
    val raw: String,
    val key: WscdKey,
)

/**
 * One Wallet Unit of the realistic test: this desktop process plays the wallet app, [wscd] is
 * its secure hardware (a phone's keystore, or an emulated one), [wp] its Wallet Provider. It
 * keeps the batches it was issued, by index, and the binding attestations that cover them.
 */
class CrestaWallet(
    val label: String,
    val wscd: Wscd,
    private val wp: WalletProviderService,
    /** The testbed wallet unit that runs OpenID4VCI for this holder (DPoP and client keys). */
    val registryUnitId: String,
) {
    lateinit var unit: EnrolledUnit
        private set
    private val keys = ConcurrentHashMap<String, WscdKey>()
    private var lastBatch: List<WscdKey> = emptyList()

    /** Held batches by credential configuration, each sorted by index. */
    val batches = LinkedHashMap<String, List<HeldCopy>>()
    var bindingAttestations: List<BindingAttestation> = emptyList()
        private set
    private val used = mutableSetOf<Int>()

    /** Timing of the last key generation in the WSCD, per key (ms). */
    val keyGenMs = mutableListOf<Double>()

    /** Wall-clock time of each signature the WSCD made, as seen from here (ms). */
    val signMs = java.util.Collections.synchronizedList(mutableListOf<Double>())

    fun key(publicKey: ECKey): WscdKey =
        keys[publicKey.computeThumbprint().toString()] ?: error("$label's WSCD did not generate key ${publicKey.computeThumbprint()}")

    fun activate(level: String): WscdActivation {
        val (unitId, challenge) = wp.startActivation(label)
        val activation = wscd.activate(challenge, level)
        unit = wp.completeActivation(unitId, activation.chain)
        return activation
    }

    /** Keys generated outside any issuance (the attacker's material, or a test's). */
    fun generate(count: Int, prefix: String, underAttestKey: Boolean = true): List<WscdKey> =
        wscd.generate(count, prefix, underAttestKey).onEach { keys[it.publicKey.computeThumbprint().toString()] = it }

    val binding: WscdBinding = object : WscdBinding {
        override val label: String get() = this@CrestaWallet.label

        override fun newKeys(n: Int): List<ECKey> {
            val generated = generate(n, "dk")
            keyGenMs += generated.map { it.genMs }
            lastBatch = generated
            return generated.map { it.publicKey }
        }

        override fun keyAttestation(keys: List<ECKey>, nonce: String?, status: KeyStorageStatusEntry): KeyAttestationJWT =
            KeyAttestationJWT(wp.keyAttestation(unit.unitId, keys.map { key(it).chain }, nonce, status))

        override fun signDer(key: ECKey, input: ByteArray): ByteArray = timedSign(key(key).alias, input)
    }

    private fun timedSign(alias: String, input: ByteArray): ByteArray {
        val started = System.nanoTime()
        return wscd.sign(alias, input).also { signMs += (System.nanoTime() - started) / 1e6 }
    }

    /** Records the batch just issued: each copy, matched to its key and so to its index. */
    fun store(configurationId: String, issued: List<StoredCredential>): List<HeldCopy> {
        val position = lastBatch.withIndex().associate { (i, k) -> k.publicKey.computeThumbprint().toString() to i }
        val copies = issued.map { credential ->
            val thumbprint = BindingAttestationCheck.cnfThumbprint(credential.raw) ?: error("an issued copy has no cnf key")
            val index = position[thumbprint] ?: error("an issued copy is bound to a key outside the batch")
            HeldCopy(index, configurationId, BindingAttestationCheck.vct(credential.raw), credential.raw, keys.getValue(thumbprint))
        }.sortedBy { it.index }
        batches[configurationId] = copies
        return copies
    }

    /** Variant B: the same binding attestations, each also bound (`cnf`) to a holder key of its own. */
    var holderBoundAttestations: List<BindingAttestation> = emptyList()
        private set

    /**
     * Phase 4 of CRESTA: one KA over the keys of every held batch, then one binding
     * attestation per index i, over the keys of the i-th copies. The KA also lists one holder
     * key per index, generated in the WSCD, for the holder-bound variant B.
     */
    fun obtainBindingAttestations(bai: BindingAttestationIssuer, decoys: Int): Pair<SignedJWT, List<BindingAttestation>> {
        val n = batches.values.minOf { it.size }
        val groups = (0 until n).map { i -> batches.values.map { batch -> batch[i].key.publicKey } }
        val holderKeys = generate(n, "bk").map { it.publicKey }
        val ka = wp.keyAttestation(unit.unitId, (groups.flatten() + holderKeys).map { key(it).chain })
        val issued = bai.issue(ka.serialize(), groups, decoys)
        bindingAttestations = issued
        holderBoundAttestations = bai.issue(ka.serialize(), groups, decoys, holderKeys = holderKeys)
        return ka to issued
    }

    /**
     * Variant B's presentation of binding attestation [index]: the disclosures of [keys] and a
     * key-binding JWT over the relying party's nonce and audience, signed in the WSCD by the
     * attestation's holder key.
     */
    fun presentHolderBound(index: Int, keys: Collection<ECKey>, nonce: String, audience: String): String {
        val ba = holderBoundAttestations.firstOrNull { it.index == index } ?: error("$label has no holder-bound attestation $index")
        val holder = key(ba.holderKey ?: error("attestation $index has no holder key"))
        val withoutKb = ba.present(keys)
        val claims = com.nimbusds.jwt.JWTClaimsSet.Builder()
            .issueTime(java.util.Date())
            .audience(audience)
            .claim("nonce", nonce)
            .claim("sd_hash", com.nimbusds.jose.util.Base64URL.encode(
                java.security.MessageDigest.getInstance("SHA-256").digest(withoutKb.toByteArray(Charsets.US_ASCII)),
            ).toString())
            .build()
        val kb = SignedJWT(
            com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.ES256)
                .type(com.nimbusds.jose.JOSEObjectType("kb+jwt"))
                .build(),
            claims,
        ).apply { sign(kbSigner(HeldCopy(index, "binding-attestation", BindingAttestationIssuer.VCT, ba.issued, holder))) }
        return withoutKb + kb.serialize()
    }

    fun copy(vct: String, index: Int): HeldCopy =
        batches.values.firstOrNull { it.firstOrNull()?.vct == vct }?.firstOrNull { it.index == index }
            ?: error("$label holds no copy $index of $vct")

    /** An index whose binding attestation and copies were never presented; marks it used. */
    fun takeIndex(): Int {
        val index = bindingAttestations.map { it.index }.firstOrNull { it !in used }
            ?: (0 until batches.values.minOf { it.size }).firstOrNull { it !in used }
            ?: error("$label has presented every index of its batches")
        used += index
        return index
    }

    fun bindingAttestation(index: Int): BindingAttestation =
        bindingAttestations.firstOrNull { it.index == index } ?: error("$label has no binding attestation $index")

    /** A JOSE signer for the key-binding JWT of [copy]: the signature is made in this WSCD. */
    fun kbSigner(copy: HeldCopy): JWSSigner = CallbackKbSigner(
        object : RemoteDeviceKey {
            override val publicKey: ECKey = copy.key.publicKey
            override val securityLevel: String = "WSCD $label"
            override fun signDer(input: ByteArray): ByteArray = timedSign(copy.key.alias, input)
        },
    )
}

/** One combined presentation and the relying party's verdicts on it. */
data class CrestaPresentation(
    val label: String,
    val verifierAccepted: Boolean,
    val verifierReason: String?,
    val binding: BindingVerdict,
    val totalMs: Double,
    val checkMs: Double,
    /** Query id to the presentation sent for it. */
    val presented: Map<String, String>,
    val bindingAttestation: String?,
    val nonce: String,
    val audience: String,
    val baInVpToken: Boolean,
) {
    val accepted: Boolean get() = verifierAccepted && binding.accepted
}

/**
 * The holder side of a combined OpenID4VP presentation against the reference verifier, plus
 * the relying party's CRESTA check (steps 2 and 3). Which wallet answers which credential is
 * the caller's choice: one wallet for a genuine holder, two for a pool.
 */
class CrestaPresenter(
    private val sink: TraceSink,
    private val verifierDriver: VerifierDriver,
    private val verifierRef: VerifierRef,
    private val check: BindingAttestationCheck,
    /** Issuer certificates the relying party trusts for this test (`issuer_chain`), PEM. */
    private val issuerChainPem: String?,
) {
    private val config = OpenId4VPConfig(
        vpFormatsSupported = VpFormatsSupported(sdJwtVc = VpFormatsSupported.SdJwtVc.HAIP),
        supportedClientIdPrefixes = listOf(SupportedClientIdPrefix.X509SanDns { _ -> true }),
    )

    suspend fun present(
        label: String,
        query: JsonObject,
        /** Which wallet, and which of its copies, answers a credential query for this vct. */
        answer: (vct: String) -> Pair<CrestaWallet, HeldCopy>,
        /** The binding attestation presentation for these presented keys, nonce and audience, if any. */
        bindingAttestation: (keys: List<ECKey>, nonce: String, audience: String) -> String?,
        baInVpToken: Boolean,
    ): CrestaPresentation {
        val flowId = "cresta-${UUID.randomUUID().toString().take(8)}"
        val client = tracedHttpClient(flowId, sink)
        val started = System.nanoTime()
        try {
            val nonce = UUID.randomUUID().toString()
            val transaction = verifierDriver.initTransaction(client, flowId, query, nonce, verifierRef, issuerChainPem)
            val openId4Vp = OpenId4Vp.overRedirects(config, client)
            val resolved = when (val r = openId4Vp.resolveRequestUri(verifierDriver.authorizationRequestUri(transaction))) {
                is Resolution.Success -> r.requestObject
                is Resolution.Invalid -> error("the wallet rejected the verifier's request: ${r.error}")
            }
            val queries = resolved.query.credentials.value
            val baQuery = queries.firstOrNull { it.vcts().firstOrNull() == BindingAttestationIssuer.VCT }
            val credentialQueries = queries.filter { it !== baQuery }

            // One key-binding signature per credential, each in the WSCD that holds its key;
            // concurrent, as two holders (or one wallet with two keys) would sign.
            val parts = coroutineScope {
                credentialQueries.map { q ->
                    async(Dispatchers.IO) {
                        val (holder, copy) = answer(q.vcts().first())
                        q to buildKbSdJwtPresentation(
                            kbSigner = holder.kbSigner(copy),
                            kbPublicKey = copy.key.publicKey,
                            raw = copy.raw,
                            requestedPaths = q.claims.orEmpty().map { it.path },
                            audience = resolved.client.id.clientId,
                            nonce = resolved.nonce,
                        )
                    }
                }.awaitAll()
            }
            val presentedKeys = parts.map { (_, vp) -> BindingAttestationCheck.cnfKey(vp) ?: error("a presentation has no cnf key") }
            val ba = bindingAttestation(presentedKeys, resolved.nonce, resolved.client.id.clientId)

            val entries = parts.associate { (q, vp) -> q.id to listOf(VerifiablePresentation.Generic(vp)) }.toMutableMap()
            if (baInVpToken && baQuery != null && ba != null) entries[baQuery.id] = listOf(VerifiablePresentation.Generic(ba))
            val outcome = openId4Vp.dispatch(resolved, Consensus.PositiveConsensus(VerifiablePresentations(entries)), encryptionParameters = null)
            val verifierAccepted = outcome !is DispatchOutcome.VerifierResponse.Rejected
            val reason = if (verifierAccepted) null else rejectionReason(flowId)

            val checkStarted = System.nanoTime()
            val verdict = check.check(parts.map { it.second }, ba)
            val checkMs = (System.nanoTime() - checkStarted) / 1e6
            val totalMs = (System.nanoTime() - started) / 1e6

            return CrestaPresentation(
                label = label,
                verifierAccepted = verifierAccepted,
                verifierReason = reason,
                binding = verdict,
                totalMs = totalMs,
                checkMs = checkMs,
                presented = parts.associate { (q, vp) -> q.id.value to vp },
                bindingAttestation = ba,
                nonce = resolved.nonce,
                audience = resolved.client.id.clientId,
                baInVpToken = baInVpToken && baQuery != null && ba != null,
            )
        } finally {
            client.close()
        }
    }

    private fun rejectionReason(flowId: String): String? =
        sink.since(0, flowId)
            .lastOrNull { it.kind == "http" && (it.status ?: 0) >= 400 && !it.responseBody.isNullOrBlank() }
            ?.responseBody?.trim()?.take(600)

    companion object {
        /**
         * The combined request of the paper's scenario: a birthdate from a PID and a graduation
         * date from a degree, both required, and, when [withBindingAttestation], the binding
         * attestation over their keys (variant B: the reference verifier demands a key-binding
         * JWT for every SD-JWT VC, even with `require_cryptographic_holder_binding` false).
         */
        fun dcql(withBindingAttestation: Boolean): JsonObject = buildJsonObject {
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
                if (withBindingAttestation) {
                    addJsonObject {
                        put("id", "ba")
                        put("format", "dc+sd-jwt")
                        putJsonObject("meta") { putJsonArray("vct_values") { add(BindingAttestationIssuer.VCT) } }
                        putJsonArray("claims") { addJsonObject { putJsonArray("path") { add("keys") } } }
                    }
                }
            }
            putJsonArray("credential_sets") {
                addJsonObject {
                    putJsonArray("options") {
                        addJsonArray {
                            add("pid")
                            add("degree")
                            if (withBindingAttestation) add("ba")
                        }
                    }
                    put("required", true)
                }
            }
        }

        private fun CredentialQuery.vcts(): List<String> =
            (meta?.get("vct_values") as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
    }
}

/**
 * The Trust Validator Service the reference issuer consults (`ISSUER_TRUST_SERVICEURL`). For a
 * KA (context WalletProviderAttestation) it trusts only chains under [walletProviderRoot]; for
 * status list tokens it keeps the issuer's default of trusting them.
 */
class TrustValidatorServer(private val port: Int, private val walletProviderRoot: X509Certificate) {
    val trusted = AtomicInteger()
    val untrusted = AtomicInteger()
    private var server: EmbeddedServer<NettyApplicationEngine, NettyApplicationEngine.Configuration>? = null

    fun start() {
        server = embeddedServer(Netty, port = port, host = "0.0.0.0") {
            install(ContentNegotiation) { json(lenientJson) }
            routing {
                post("/trust") {
                    val body = lenientJson.parseToJsonElement(call.receiveText()).jsonObject
                    val context = body["verificationContext"]?.jsonPrimitive?.contentOrNull
                    val factory = CertificateFactory.getInstance("X.509")
                    val chain = body["chain"]?.jsonArray.orEmpty().map {
                        factory.generateCertificate(Base64.getDecoder().decode(it.jsonPrimitive.content).inputStream()) as X509Certificate
                    }
                    val (ok, anchor) = when (context) {
                        "WalletProviderAttestation" -> {
                            val leaf = chain.firstOrNull()
                            val underRoot = leaf != null && (leaf.verifiesUnder(walletProviderRoot.publicKey) ||
                                leaf.publicKey.encoded.contentEquals(walletProviderRoot.publicKey.encoded))
                            underRoot to walletProviderRoot
                        }
                        else -> chain.isNotEmpty() to chain.lastOrNull()
                    }
                    (if (ok) trusted else untrusted).incrementAndGet()
                    val reply = buildJsonObject {
                        put("trusted", ok)
                        if (ok && anchor != null) put("trustAnchor", Base64.getEncoder().encodeToString(anchor.encoded))
                    }
                    call.respondText(reply.toString(), ContentType.Application.Json)
                }
            }
        }.start(wait = false)
    }

    fun stop() {
        server?.stop(500, 1000)
    }
}
