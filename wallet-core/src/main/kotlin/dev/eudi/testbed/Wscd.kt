package dev.eudi.testbed

import com.nimbusds.jose.jwk.ECKey
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.double
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.bouncycastle.asn1.x500.X500Name
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.time.Instant
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * The public key with its coordinates only. A JWK parsed from an attestation certificate
 * carries the certificate (`x5c`), and one generated here a `kid`; neither may reach a KA or a
 * credential's `cnf`, which would then expose the Android attestation to issuers and relying
 * parties, or name a key the key-binding JWT does not.
 */
fun ECKey.bare(): ECKey = ECKey.Builder(curve, x, y).build()

/** A key generated in a WSCD: its alias there, its public half and its attestation chain. */
data class WscdKey(
    val alias: String,
    val publicKey: ECKey,
    /** Key certificate first, then the certificate of the key that signed it, up to a root. */
    val chain: List<X509Certificate>,
    val genMs: Double,
)

/** The outcome of activation: the attest key's chain, as the platform attested it. */
data class WscdActivation(
    val chain: List<X509Certificate>,
    /** STRONGBOX or TEE: where the attest key, and every key it attests, lives. */
    val level: String,
    val genMs: Double,
)

/**
 * The secure hardware of one Wallet Unit, as the wallet app uses it: an attest key made at
 * activation, device keys generated under it, signatures. Nothing here returns a private key.
 * [PhoneWscd] is a real Android Keystore; [SoftWscd] emulates one for runs without a phone.
 */
interface Wscd : AutoCloseable {
    val label: String

    /** Generates a fresh attest key, attested by the platform over [challenge]. */
    fun activate(challenge: ByteArray, level: String = "strongbox"): WscdActivation

    /**
     * Generates [count] signing keys at the attest key's level, each attested by the attest key.
     * With [underAttestKey] false they are attested by the platform key instead: ordinary keys,
     * which only an attacker would offer a Wallet Provider.
     */
    fun generate(count: Int, prefix: String = "dk", underAttestKey: Boolean = true): List<WscdKey>

    /** ECDSA P-256 with SHA-256 over [data] with key [alias]; the raw DER signature. */
    fun sign(alias: String, data: ByteArray): ByteArray

    override fun close() = Unit
}

/**
 * The WSCD of a real phone: the `wscd-app` instrumentation, reached over `adb forward` on
 * [port]. One JSON request per line; every call blocks until the phone answers.
 */
class PhoneWscd(
    override val label: String,
    private val port: Int,
    private val host: String = "127.0.0.1",
) : Wscd {
    // `also`, not `apply`: inside `apply`, `port` would be the unconnected socket's own port (0).
    private val socket = Socket().also {
        it.tcpNoDelay = true
        it.connect(InetSocketAddress(host, port), 5_000)
        it.soTimeout = 60_000
    }
    private val input = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8))
    private val output = OutputStreamWriter(socket.getOutputStream(), Charsets.UTF_8)

    /** Device and keystore facts, as the phone reports them. */
    val info: JsonObject by lazy { call(buildJsonObject { put("op", "info") }) }

    /** The attest key's chain from this connection's activation. */
    private var attestKeyChain: List<X509Certificate> = emptyList()

    @Synchronized
    private fun call(request: JsonObject): JsonObject {
        output.write(request.toString())
        output.write("\n")
        output.flush()
        val line = input.readLine() ?: error("WSCD '$label' closed the connection")
        val reply = lenientJson.parseToJsonElement(line).jsonObject
        if (reply["ok"]?.jsonPrimitive?.boolean != true) {
            error("WSCD '$label' refused '${request["op"]?.jsonPrimitive?.contentOrNull}': " +
                (reply["error"]?.jsonPrimitive?.contentOrNull ?: line))
        }
        return reply
    }

    override fun activate(challenge: ByteArray, level: String): WscdActivation {
        val reply = call(buildJsonObject {
            put("op", "activate")
            put("level", level)
            put("challenge", b64(challenge))
        })
        attestKeyChain = certificates(reply["chain"]!!.jsonArray)
        return WscdActivation(
            chain = attestKeyChain,
            level = reply["level"]!!.jsonPrimitive.content,
            genMs = reply["gen_ms"]!!.jsonPrimitive.double,
        )
    }

    override fun generate(count: Int, prefix: String, underAttestKey: Boolean): List<WscdKey> {
        val reply = call(buildJsonObject {
            put("op", "generate")
            put("count", count)
            put("prefix", prefix)
            put("under_attest_key", underAttestKey)
        })
        return reply["keys"]!!.jsonArray.map { element ->
            val k = element.jsonObject
            // With an app attest key, the keystore returns the key's certificate only: the app
            // appends the attest key's own chain, as a wallet does before sending it on.
            val chain = certificates(k["chain"]!!.jsonArray).let { returned ->
                if (underAttestKey && returned.size == 1) returned + attestKeyChain else returned
            }
            WscdKey(
                alias = k["alias"]!!.jsonPrimitive.content,
                publicKey = ECKey.parse(chain.first()).bare(),
                chain = chain,
                genMs = k["gen_ms"]!!.jsonPrimitive.double,
            )
        }
    }

    override fun sign(alias: String, data: ByteArray): ByteArray {
        val reply = call(buildJsonObject {
            put("op", "sign")
            put("alias", alias)
            put("data", b64(data))
        })
        return Base64.getDecoder().decode(reply["signature"]!!.jsonPrimitive.content)
    }

    /** Deletes the given keys from the phone (spent copies, or an attacker's throwaway keys). */
    fun delete(aliases: List<String>) {
        call(buildJsonObject {
            put("op", "delete")
            putJsonArray("aliases") { aliases.forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) } }
        })
    }

    /** Stops the instrumentation on the phone; the connection is unusable afterwards. */
    fun quit() {
        runCatching { call(buildJsonObject { put("op", "quit") }) }
        close()
    }

    override fun close() {
        runCatching { socket.close() }
    }

    private companion object {
        fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

        fun certificates(array: JsonArray): List<X509Certificate> {
            val factory = CertificateFactory.getInstance("X.509")
            return array.map {
                factory.generateCertificate(Base64.getDecoder().decode(it.jsonPrimitive.content).inputStream())
                    as X509Certificate
            }
        }
    }
}

/**
 * An emulated attestation PKI with the shape of Android's: a root and a factory batch key,
 * shared by every [SoftWscd] made from it. It stands in for Google's roots when no phone is
 * attached.
 */
class SoftAttestationPki {
    private val rootKey: ECKey = WalletKeys.generateKey("soft-attestation-root")
    private val batchKey: ECKey = WalletKeys.generateKey("soft-attestation-batch")

    val root: X509Certificate = issueCertificate(
        subject = X500Name("CN=EUDI Testbed Soft Attestation Root"),
        publicKey = rootKey.toPublicKey(),
        issuer = X500Name("CN=EUDI Testbed Soft Attestation Root"),
        signingKey = rootKey,
        validUntil = Instant.now().plusSeconds(20L * 365 * 24 * 3600),
        ca = true,
    )

    private val batch: X509Certificate = issueCertificate(
        subject = X500Name("CN=EUDI Testbed Soft StrongBox Batch"),
        publicKey = batchKey.toPublicKey(),
        issuer = X500Name.getInstance(root.subjectX500Principal.encoded),
        signingKey = rootKey,
        validUntil = Instant.now().plusSeconds(10L * 365 * 24 * 3600),
        ca = true,
    )

    /** What the platform key does at activation: certify a new attest key. */
    internal fun certifyAttestKey(key: ECKey, description: KeyDescription): List<X509Certificate> =
        listOf(
            issueCertificate(
                subject = KEYSTORE_SUBJECT,
                publicKey = key.toPublicKey(),
                issuer = X500Name.getInstance(batch.subjectX500Principal.encoded),
                signingKey = batchKey,
                validUntil = KEYSTORE_NOT_AFTER,
                description = description,
            ),
            batch,
            root,
        )

    internal companion object {
        val KEYSTORE_SUBJECT = X500Name("CN=Android Keystore Key")
        val KEYSTORE_NOT_AFTER: Instant = ZonedDateTime.of(2048, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC).toInstant()
    }
}

/**
 * A software WSCD with the behaviour of KeyMint with an app attest key: the attest key signs
 * only the attestations of keys generated under it, with origin GENERATED. Used when no phone
 * is attached, and by the tests.
 */
class SoftWscd(
    override val label: String,
    private val pki: SoftAttestationPki,
    private val app: AttestationApplicationId = AttestationAuthority.TESTBED_WALLET,
) : Wscd {
    private val random = SecureRandom()
    private val keys = ConcurrentHashMap<String, ECKey>()
    private var attestKey: ECKey? = null
    private var attestKeyChain: List<X509Certificate> = emptyList()
    private var counter = 0

    override fun activate(challenge: ByteArray, level: String): WscdActivation {
        val started = System.nanoTime()
        keys.clear()
        val ak = WalletKeys.generateKey("soft-attest-key")
        attestKey = ak
        attestKeyChain = pki.certifyAttestKey(ak, description(setOf(KeyDescription.PURPOSE_ATTEST_KEY), challenge))
        return WscdActivation(attestKeyChain, "STRONGBOX", (System.nanoTime() - started) / 1e6)
    }

    override fun generate(count: Int, prefix: String, underAttestKey: Boolean): List<WscdKey> {
        val ak = attestKey ?: error("WSCD '$label' is not activated")
        return List(count) {
            val started = System.nanoTime()
            val alias = "$prefix-${counter++}"
            val key = WalletKeys.generateKey(alias)
            keys[alias] = key
            val challenge = ByteArray(16).also(random::nextBytes)
            val chain = if (underAttestKey) {
                listOf(
                    issueCertificate(
                        subject = SoftAttestationPki.KEYSTORE_SUBJECT,
                        publicKey = key.toPublicKey(),
                        issuer = X500Name.getInstance(attestKeyChain.first().subjectX500Principal.encoded),
                        signingKey = ak,
                        validUntil = SoftAttestationPki.KEYSTORE_NOT_AFTER,
                        description = description(setOf(KeyDescription.PURPOSE_SIGN), challenge),
                    ),
                ) + attestKeyChain
            } else {
                pki.certifyAttestKey(key, description(setOf(KeyDescription.PURPOSE_SIGN), challenge))
            }
            WscdKey(alias, key.bare(), chain, (System.nanoTime() - started) / 1e6)
        }
    }

    override fun sign(alias: String, data: ByteArray): ByteArray {
        val key = keys[alias] ?: error("WSCD '$label' holds no key '$alias'")
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(key.toECPrivateKey() as ECPrivateKey)
            update(data)
            sign()
        }
    }

    private fun description(purposes: Set<Int>, challenge: ByteArray) = KeyDescription(
        securityLevel = KeyDescription.SECURITY_LEVEL_STRONGBOX,
        challenge = challenge,
        purposes = purposes,
        origin = KeyDescription.ORIGIN_GENERATED,
        rootOfTrust = RootOfTrust.LOCKED_VERIFIED,
        applicationId = app,
    )
}
