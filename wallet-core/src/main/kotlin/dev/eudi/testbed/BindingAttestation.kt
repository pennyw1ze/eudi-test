package dev.eudi.testbed

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jose.util.X509CertUtils
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date

/**
 * One binding attestation link^i as the wallet stores it: the issuer-signed JWT, whose `keys`
 * array holds only salted digests, and the disclosure of each key, by JWK thumbprint.
 */
data class BindingAttestation(
    val index: Int,
    val issuerJwt: String,
    /** Disclosure (base64url of `[salt, jwk]`) per key thumbprint. */
    val disclosures: Map<String, String>,
    /** Entries of `keys`, real and decoy. */
    val entries: Int,
    /**
     * The key in `cnf`, when the BAI bound this attestation to a holder key of its own (variant B):
     * the reference verifier, which demands a key-binding JWT for every SD-JWT VC, then accepts it.
     */
    val holderKey: ECKey? = null,
) {
    /** The full SD-JWT as issued: the JWT and every disclosure. */
    val issued: String get() = issuerJwt + "~" + disclosures.values.joinToString("~") + "~"

    /**
     * The presentation for a relying party that asked for credentials bound to [keys]: the
     * disclosures of those keys only, and no key-binding JWT (a binding attestation has no
     * holder key of its own; the device signatures of the credentials it covers are the proof).
     */
    fun present(keys: Collection<ECKey>): String {
        val selected = keys.map { key ->
            val thumbprint = key.computeThumbprint().toString()
            disclosures[thumbprint] ?: error("binding attestation $index does not cover key ${thumbprint.take(12)}")
        }
        return issuerJwt + "~" + selected.joinToString("~") + "~"
    }
}

/**
 * The Binding Attestation Issuer (BAI) of the paper's Section 4.2: an ordinary issuer that
 * verifies a KA signed by a Wallet Provider on its trusted list and issues, for each batch
 * index i, one SD-JWT VC whose selectively disclosable attributes are the keys pk^i_1..pk^i_k.
 * It never sees a credential or an attribute: only the public keys listed in the KA.
 */
class BindingAttestationIssuer(
    trustedWalletProviderRoots: List<X509Certificate>,
    private val clock: () -> Instant = Instant::now,
) {
    val id: String = "https://localhost/eudi-testbed/bai"
    val vct: String = VCT

    private val wpRoots: List<PublicKey> = trustedWalletProviderRoots.map { it.publicKey }
    private val caKey: ECKey = WalletKeys.generateKey("bai-ca")
    private val signingKey: ECKey = WalletKeys.generateKey("bai")
    private val random = SecureRandom()

    /** The BAI's CA: the trust anchor a relying party lists for binding attestations. */
    val root: X509Certificate = issueCertificate(
        subject = X500Name("CN=EUDI Testbed BAI Root"),
        publicKey = caKey.toPublicKey(),
        issuer = X500Name("CN=EUDI Testbed BAI Root"),
        signingKey = caKey,
        validUntil = Instant.now().plusSeconds(10L * 365 * 24 * 3600),
        ca = true,
    )

    /** The certificate in the `x5c` header of every binding attestation. */
    val certificate: X509Certificate = issuedBy(caKey, root, signingKey, id)

    /** When false every call fails: used to show that presentations never contact the BAI. */
    @Volatile var online: Boolean = true

    /**
     * Verifies [keyAttestation] and issues one binding attestation per group of [groups]; group
     * i holds the keys of the i-th copies. Every key of every group must be listed in the KA:
     * keys from two KAs, or keys the KA does not list, are refused.
     */
    fun issue(
        keyAttestation: String,
        groups: List<List<ECKey>>,
        decoys: Int = 0,
        lifetime: Duration = Duration.ofDays(30),
        /** One holder key per group, also listed in the KA, for holder-bound attestations. */
        holderKeys: List<ECKey>? = null,
    ): List<BindingAttestation> {
        if (!online) throw Refused("the BAI is offline")
        val listed = verifyKeyAttestation(keyAttestation)
        if (groups.isEmpty() || groups.any { it.isEmpty() }) throw Refused("no keys to bind")
        if (holderKeys != null && holderKeys.size != groups.size) throw Refused("one holder key per binding attestation")
        (groups.flatten() + holderKeys.orEmpty()).forEach { key ->
            val thumbprint = key.computeThumbprint().toString()
            if (thumbprint !in listed) {
                throw Refused("key ${thumbprint.take(12)} is not listed in the KA, so nothing shows it shares a WSCD with the others")
            }
        }
        return mint(groups, decoys, lifetime, holderKeys)
    }

    /** Signs one binding attestation per group, with [decoys] random digests each. */
    internal fun mint(
        groups: List<List<ECKey>>,
        decoys: Int,
        lifetime: Duration = Duration.ofDays(30),
        holderKeys: List<ECKey>? = null,
    ): List<BindingAttestation> {
        val now = clock()
        return groups.mapIndexed { index, keys ->
            val disclosures = keys.distinctBy { it.computeThumbprint().toString() }.associate { key ->
                val salt = Base64URL.encode(ByteArray(16).also(random::nextBytes)).toString()
                val json = JsonArray(listOf(JsonPrimitive(salt), lenientJson.parseToJsonElement(key.bare().toJSONString())))
                key.computeThumbprint().toString() to Base64URL.encode(json.toString().toByteArray()).toString()
            }
            val digests = disclosures.values.map { digest(it) } +
                List(decoys) { Base64URL.encode(sha256(ByteArray(32).also(random::nextBytes))).toString() }
            val claims = JWTClaimsSet.Builder()
                .issuer(id)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(lifetime)))
                .claim("vct", vct)
                .claim("_sd_alg", "sha-256")
                .claim("keys", digests.shuffled(random).map { mapOf("..." to it) })
                .apply { holderKeys?.get(index)?.let { claim("cnf", mapOf("jwk" to it.bare().toJSONObject())) } }
                .build()
            val jwt = SignedJWT(
                JWSHeader.Builder(JWSAlgorithm.ES256)
                    .type(JOSEObjectType("dc+sd-jwt"))
                    .x509CertChain(listOf(certificate.asX5cEntry()))
                    .build(),
                claims,
            ).apply { sign(ECDSASigner(signingKey)) }
            BindingAttestation(index, jwt.serialize(), disclosures, digests.size, holderKeys?.get(index)?.bare())
        }
    }

    /** The thumbprints of the keys a KA lists, once its signature and its signer are checked. */
    private fun verifyKeyAttestation(compact: String): Set<String> {
        val jwt = runCatching { SignedJWT.parse(compact) }.getOrNull() ?: throw Refused("the KA is not a JWS")
        if (jwt.header.type?.type != "key-attestation+jwt") throw Refused("the KA has type ${jwt.header.type}")
        val signer = jwt.header.x509CertChain?.firstOrNull()?.decode()?.let { X509CertUtils.parse(it) }
            ?: throw Refused("the KA carries no x5c certificate")
        if (wpRoots.none { signer.verifiesUnder(it) || signer.publicKey.encoded.contentEquals(it.encoded) }) {
            throw Refused("the KA is not signed by a Wallet Provider on the BAI's trusted list")
        }
        if (runCatching { signer.checkValidity(Date.from(clock())) }.isFailure) throw Refused("the KA signer's certificate is not valid")
        if (!runCatching { jwt.verify(ECDSAVerifier(ECKey.parse(signer))) }.getOrDefault(false)) {
            throw Refused("the KA's signature does not verify")
        }
        val exp = jwt.jwtClaimsSet.expirationTime ?: throw Refused("the KA has no expiry")
        if (exp.toInstant().isBefore(clock())) throw Refused("the KA expired at $exp")
        @Suppress("UNCHECKED_CAST")
        val keys = jwt.jwtClaimsSet.getListClaim("attested_keys") as? List<Map<String, Any>> ?: throw Refused("the KA lists no keys")
        return keys.map { JWK.parse(it).computeThumbprint().toString() }.toSet()
    }

    companion object {
        const val VCT = "urn:eudi:binding-attestation:1"

        internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        /** The SD-JWT digest of a disclosure: SHA-256 over its base64url ASCII form. */
        internal fun digest(disclosure: String): String =
            Base64URL.encode(sha256(disclosure.toByteArray(Charsets.US_ASCII))).toString()

        /** The BAI's signing certificate, issued by its CA, naming its issuer URI as SAN. */
        private fun issuedBy(caKey: ECKey, ca: X509Certificate, key: ECKey, uri: String): X509Certificate {
            val now = Instant.now()
            val builder = JcaX509v3CertificateBuilder(
                X500Name.getInstance(ca.subjectX500Principal.encoded),
                BigInteger(64, SecureRandom()),
                Date.from(now.minusSeconds(60)),
                Date.from(now.plusSeconds(365L * 24 * 3600)),
                X500Name("CN=EUDI Testbed Binding Attestation Issuer"),
                key.toPublicKey(),
            ).addExtension(
                Extension.subjectAlternativeName,
                false,
                GeneralNames(arrayOf(GeneralName(GeneralName.dNSName, "localhost"), GeneralName(GeneralName.uniformResourceIdentifier, uri))),
            )
            val signer = JcaContentSignerBuilder("SHA256withECDSA").build(caKey.toPrivateKey())
            return JcaX509CertificateConverter().getCertificate(builder.build(signer))
        }
    }
}

/** The relying party's verdict on steps 2 and 3 of CRESTA. */
data class BindingVerdict(
    val accepted: Boolean,
    val reason: String?,
    val presentedKeys: List<String>,
    val disclosedKeys: List<String>,
)

/**
 * Steps 2 and 3 of the relying party (paper Section 4.1): the binding attestation is signed by
 * a BAI on the trusted list, and the keys it discloses are exactly the `cnf` keys of the
 * presented credentials. Step 1, the standard verification of every credential (the binding
 * attestation included), is the reference verifier's.
 */
class BindingAttestationCheck(trustedBais: List<X509Certificate>) {
    private val trusted: List<PublicKey> = trustedBais.map { it.publicKey }

    fun check(credentials: List<String>, bindingAttestation: String?): BindingVerdict {
        val presented = credentials.map { cnfThumbprint(it) ?: return reject("a presented credential has no cnf key", emptyList(), emptyList()) }
        return checkAgainst(presented, bindingAttestation)
    }

    /**
     * Steps 2 and 3 given the thumbprints of the `cnf` keys that step 1 already read off the
     * presented credentials.
     */
    fun checkAgainst(presentedThumbprints: List<String>, bindingAttestation: String?): BindingVerdict {
        val presented = presentedThumbprints.distinct().sorted()
        if (bindingAttestation == null) return reject("no binding attestation was presented", presented, emptyList())
        val parts = bindingAttestation.split("~")
        val jwt = runCatching { SignedJWT.parse(parts.first()) }.getOrNull()
            ?: return reject("the binding attestation is not an SD-JWT", presented, emptyList())
        val signer = jwt.header.x509CertChain?.firstOrNull()?.decode()?.let { X509CertUtils.parse(it) }
            ?: return reject("the binding attestation carries no x5c certificate", presented, emptyList())
        if (trusted.none { it.encoded.contentEquals(signer.publicKey.encoded) || signer.verifiesUnder(it) }) {
            return reject("the binding attestation is not issued by a trusted BAI", presented, emptyList())
        }
        if (!runCatching { jwt.verify(ECDSAVerifier(ECKey.parse(signer))) }.getOrDefault(false)) {
            return reject("the binding attestation's signature does not verify", presented, emptyList())
        }
        val claims = jwt.jwtClaimsSet
        if (claims.getStringClaim("vct") != BindingAttestationIssuer.VCT) {
            return reject("the binding attestation has vct ${claims.getStringClaim("vct")}", presented, emptyList())
        }
        @Suppress("UNCHECKED_CAST")
        val digests = (claims.getListClaim("keys") as? List<Map<String, Any>>).orEmpty().mapNotNull { it["..."] as? String }.toSet()
        // The last segment is empty, or a key-binding JWT when the attestation is holder-bound.
        val disclosed = parts.drop(1).dropLast(1).filter { it.isNotEmpty() }.map { disclosure ->
            if (BindingAttestationIssuer.digest(disclosure) !in digests) {
                return reject("a disclosed key is not in the binding attestation", presented, emptyList())
            }
            val array = lenientJson.parseToJsonElement(String(Base64URL(disclosure).decode())) as? JsonArray
                ?: return reject("a disclosure is not an array element disclosure", presented, emptyList())
            val jwk = array.getOrNull(1) as? JsonObject ?: return reject("a disclosure carries no key", presented, emptyList())
            ECKey.parse(jwk.toString()).computeThumbprint().toString()
        }.distinct().sorted()
        if (disclosed != presented) {
            return reject("the binding attestation does not cover exactly the presented keys", presented, disclosed)
        }
        return BindingVerdict(true, null, presented, disclosed)
    }

    private fun reject(reason: String, presented: List<String>, disclosed: List<String>) =
        BindingVerdict(false, reason, presented, disclosed)

    companion object {
        /** Thumbprint of the `cnf.jwk` of an SD-JWT VC (issued or presented form). */
        fun cnfThumbprint(sdJwt: String): String? = cnfKey(sdJwt)?.computeThumbprint()?.toString()

        fun cnfKey(sdJwt: String): ECKey? = runCatching {
            val payload = SignedJWT.parse(sdJwt.substringBefore('~')).payload.toString()
            val cnf = lenientJson.parseToJsonElement(payload).jsonObject["cnf"]?.jsonObject ?: return null
            ECKey.parse(cnf["jwk"]!!.jsonObject.toString())
        }.getOrNull()

        /** The vct of an SD-JWT VC, if it has one. */
        fun vct(sdJwt: String): String? = runCatching {
            val payload = SignedJWT.parse(sdJwt.substringBefore('~')).payload.toString()
            lenientJson.parseToJsonElement(payload).jsonObject["vct"]?.jsonPrimitive?.contentOrNull
        }.getOrNull()
    }
}
