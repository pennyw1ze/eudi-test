package dev.eudi.testbed

import com.nimbusds.jose.crypto.impl.ECDSA
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.util.Base64URL
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** Medians of the relying party's verification work on one real combined presentation. */
@Serializable
data class CostResult(
    val runs: Int,
    val warmup: Int,
    val repetitions: Int,
    /** Median per repetition, ms. */
    val es256VerifyMs: List<Double>,
    val baselineMs: List<Double>,
    val bindingCheckMs: List<Double>,
    /** Variant A: baseline plus steps 2 and 3 on a binding attestation without holder binding. */
    val withBindingMs: List<Double>,
    /** Variant B: baseline plus the binding attestation verified like a credential, then step 3. */
    val withHolderBoundMs: List<Double>?,
    val baselineSignatureVerifications: Int,
    val withBindingSignatureVerifications: Int,
    val withHolderBoundSignatureVerifications: Int,
    val baselineBytes: Int,
    val bindingAttestationBytes: Int,
    val holderBoundAttestationBytes: Int?,
    /** Size of a presented binding attestation (two keys disclosed) by number of decoy digests. */
    val bindingAttestationBytesByDecoys: Map<Int, Int>,
    val javaVersion: String,
    val cpu: String,
)

/**
 * The cost table of the paper's Section 5, measured on the artifacts of a real run: the two
 * credential presentations and the binding attestation that the relying party accepted.
 *
 * Baseline is what a relying party does for any combined presentation of two SD-JWT VCs:
 * per credential, the issuer's signature, the digests of the disclosures, the key-binding JWT's
 * signature, its nonce, audience and sd_hash (four ECDSA verifications in all). Variant A adds
 * steps 2 and 3: the BAI's signature, the digests of the disclosed keys and the comparison with
 * the `cnf` keys (one more verification). Variant B verifies the holder-bound attestation like a
 * credential (two more) and compares the keys. Signatures are checked with JCA's
 * SHA256withECDSA; issuer keys are taken from `x5c` and certificate chains are not validated,
 * in every column alike.
 */
object CrestaBench {
    private val factory: CertificateFactory = CertificateFactory.getInstance("X.509")

    fun run(
        plain: CrestaPresentation,
        holderBound: CrestaPresentation?,
        bindingCheck: BindingAttestationCheck,
        sizeOf: (decoys: Int) -> Int,
        runs: Int = 4001,
        warmup: Int = 1000,
        repetitions: Int = 3,
    ): CostResult {
        val credentials = listOf(plain.presented.getValue("pid"), plain.presented.getValue("degree"))
        val bindingAttestation = plain.bindingAttestation!!
        val nonce = plain.nonce
        val audience = plain.audience
        // Sanity first: every path must accept the real artifacts before it is timed.
        val thumbprints = credentials.map { verifyCredential(it, nonce, audience) ?: error("baseline verification failed") }
        check(bindingCheck.checkAgainst(thumbprints, bindingAttestation).accepted) { "the binding check failed on the real artifacts" }
        val b = holderBound?.let { p ->
            listOf(p.presented.getValue("pid"), p.presented.getValue("degree"), p.bindingAttestation!!)
        }
        fun variantB(): Boolean {
            val (pid, degree, ba) = b!!
            val keys = listOf(pid, degree).map { verifyCredential(it, holderBound.nonce, holderBound.audience)!! }
            checkNotNull(verifyCredential(ba, holderBound.nonce, holderBound.audience)) { "the holder-bound attestation did not verify" }
            return bindingCheck.checkAgainst(keys, ba).accepted
        }
        if (b != null) check(variantB()) { "variant B failed on the real artifacts" }

        val issuerJwt = credentials.first().substringBefore('~')
        val issuerKey = x5cKey(issuerJwt)
        fun baseline(): List<String> = credentials.map { verifyCredential(it, nonce, audience)!! }

        val es256 = mutableListOf<Double>()
        val base = mutableListOf<Double>()
        val checkOnly = mutableListOf<Double>()
        val withBinding = mutableListOf<Double>()
        val withHolderBound = mutableListOf<Double>()
        repeat(repetitions) {
            es256 += median(runs, warmup) { check(verifyJws(issuerJwt, issuerKey)) }
            base += median(runs, warmup) { baseline() }
            checkOnly += median(runs, warmup) { check(bindingCheck.checkAgainst(thumbprints, bindingAttestation).accepted) }
            withBinding += median(runs, warmup) { check(bindingCheck.checkAgainst(baseline(), bindingAttestation).accepted) }
            if (b != null) withHolderBound += median(runs, warmup) { check(variantB()) }
        }
        return CostResult(
            runs = runs,
            warmup = warmup,
            repetitions = repetitions,
            es256VerifyMs = es256,
            baselineMs = base,
            bindingCheckMs = checkOnly,
            withBindingMs = withBinding,
            withHolderBoundMs = withHolderBound.takeIf { b != null },
            baselineSignatureVerifications = 2 * credentials.size,
            withBindingSignatureVerifications = 2 * credentials.size + 1,
            withHolderBoundSignatureVerifications = 2 * credentials.size + 2,
            baselineBytes = credentials.sumOf { it.toByteArray().size },
            bindingAttestationBytes = bindingAttestation.toByteArray().size,
            holderBoundAttestationBytes = b?.get(2)?.toByteArray()?.size,
            bindingAttestationBytesByDecoys = listOf(0, 8, 16, 32).associateWith(sizeOf),
            javaVersion = System.getProperty("java.vm.name") + " " + System.getProperty("java.version"),
            cpu = cpuName(),
        )
    }

    /**
     * Step 1 for one SD-JWT VC presentation with key binding; the thumbprint of its `cnf` key if
     * every check passes, null otherwise.
     */
    fun verifyCredential(vp: String, nonce: String, audience: String): String? {
        val segments = vp.split('~')
        val issuerJwt = segments.first()
        val kbJwt = segments.last()
        if (kbJwt.isEmpty()) return null
        if (!verifyJws(issuerJwt, x5cKey(issuerJwt))) return null
        val payload = json(issuerJwt.split('.')[1])
        val digests = HashSet<String>()
        collectDigests(payload, digests)
        var pending = segments.subList(1, segments.size - 1).filter { it.isNotEmpty() }
        while (pending.isNotEmpty()) {
            val (known, unknown) = pending.partition { BindingAttestationIssuer.digest(it) in digests }
            if (known.isEmpty()) return null
            known.forEach { collectDigests(lenientJson.parseToJsonElement(String(Base64URL(it).decode())), digests) }
            pending = unknown
        }
        val cnf = ECKey.parse(payload.jsonObject["cnf"]!!.jsonObject["jwk"]!!.jsonObject.toString())
        if (!verifyJws(kbJwt, cnf.toECPublicKey())) return null
        val kb = json(kbJwt.split('.')[1]).jsonObject
        if (kb["nonce"]?.jsonPrimitive?.contentOrNull != nonce || kb["aud"]?.jsonPrimitive?.contentOrNull != audience) return null
        val sdHash = Base64URL.encode(sha256(vp.substring(0, vp.length - kbJwt.length).toByteArray(Charsets.US_ASCII))).toString()
        if (kb["sd_hash"]?.jsonPrimitive?.contentOrNull != sdHash) return null
        return cnf.computeThumbprint().toString()
    }

    fun verifyJws(compact: String, key: PublicKey): Boolean {
        val dot = compact.lastIndexOf('.')
        val der = ECDSA.transcodeSignatureToDER(Base64URL(compact.substring(dot + 1)).decode())
        return Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(compact.substring(0, dot).toByteArray(Charsets.US_ASCII))
            verify(der)
        }
    }

    private fun x5cKey(jwt: String): PublicKey {
        val header = json(jwt.substringBefore('.')).jsonObject
        val leaf = header["x5c"]!!.jsonArray.first().jsonPrimitive.content
        return (factory.generateCertificate(java.util.Base64.getDecoder().decode(leaf).inputStream()) as X509Certificate).publicKey
    }

    private fun json(b64: String): JsonElement = lenientJson.parseToJsonElement(String(Base64URL(b64).decode()))

    private fun collectDigests(element: JsonElement, into: MutableSet<String>) {
        when (element) {
            is JsonObject -> element.forEach { (name, value) ->
                if (name == "_sd" && value is JsonArray) value.forEach { (it as? JsonPrimitive)?.contentOrNull?.let(into::add) }
                else if (name == "..." && value is JsonPrimitive) into.add(value.content)
                else collectDigests(value, into)
            }
            is JsonArray -> element.forEach { collectDigests(it, into) }
            else -> Unit
        }
    }

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    private inline fun median(runs: Int, warmup: Int, block: () -> Unit): Double {
        repeat(warmup) { block() }
        val samples = DoubleArray(runs)
        for (i in 0 until runs) {
            val t = System.nanoTime()
            block()
            samples[i] = (System.nanoTime() - t) / 1e6
        }
        samples.sort()
        return samples[runs / 2]
    }

    private fun cpuName(): String = runCatching {
        java.io.File("/proc/cpuinfo").readLines().first { it.startsWith("model name") }.substringAfter(":").trim()
    }.getOrDefault(System.getProperty("os.arch"))
}
