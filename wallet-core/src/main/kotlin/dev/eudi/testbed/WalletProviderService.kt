package dev.eudi.testbed

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.bouncycastle.asn1.x500.X500Name
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/** A refusal by the Wallet Provider, the BAI or a check, with the reason it gives. */
class Refused(message: String) : Exception(message)

/** An attest key the Wallet Provider verified at activation and recorded for a Wallet Unit. */
data class EnrolledUnit(
    val unitId: String,
    val label: String,
    val attestKey: PublicKey,
    /** SHA-256 of the attest key's SubjectPublicKeyInfo, base64url. */
    val attestKeyThumbprint: String,
    /** KeyMint security level of the attest key (TEE or StrongBox). */
    val securityLevel: Int,
    val packageNames: Set<String>,
    val activatedAt: Instant,
    /** The attest key's chain as verified at activation; never re-checked for validity later. */
    val chain: List<X509Certificate>,
)

/**
 * The Wallet Provider of the paper's Section 4 ("Attest keys in Android"), with the two jobs
 * CRESTA gives it.
 *
 * Activation: the wallet generates an attest key over the Wallet Provider's challenge; the
 * Wallet Provider verifies its chain up to the platform's attestation root (purpose
 * ATTEST_KEY only, generated in secure hardware, first attestation in the chain, fresh
 * challenge, verified boot, trusted wallet app) and records the attest key for the unit. The
 * chain is checked here, while it is valid: a remotely provisioned platform certificate lasts
 * about two weeks, and later checks rely on the recorded key instead.
 *
 * Key Attestation: given the chains of keys the wallet generated, it lists them in one KA only
 * if every key was generated in secure hardware under the attest key it recorded for that
 * unit. Keys under any other attest key, imported keys and keys certified by an ordinary key
 * are refused. The KA is a `key-attestation+jwt` as OpenID4VCI 1.0 Appendix D defines it,
 * signed under a certificate of this provider's CA, which issuers and the BAI trust.
 */
class WalletProviderService(
    /** Platform attestation roots (Google's roots, or an emulated PKI's root). */
    trustedRoots: List<X509Certificate>,
    private val policy: AttestationPolicy = AttestationPolicy(),
    private val clock: () -> Instant = Instant::now,
) {
    val id: String = "https://localhost/eudi-testbed/wallet-provider"

    private val rootKeys: List<PublicKey> = trustedRoots.map { it.publicKey }
    private val caKey: ECKey = WalletKeys.generateKey("wallet-provider-ca")
    private val signingKey: ECKey = WalletKeys.generateKey("wallet-provider-ka")

    /** The CA that issuers and the BAI put on their trusted list of Wallet Providers. */
    val root: X509Certificate = issueCertificate(
        subject = X500Name("CN=EUDI Testbed Wallet Provider CA"),
        publicKey = caKey.toPublicKey(),
        issuer = X500Name("CN=EUDI Testbed Wallet Provider CA"),
        signingKey = caKey,
        validUntil = Instant.now().plusSeconds(10L * 365 * 24 * 3600),
        ca = true,
    )

    /** The certificate in the `x5c` header of every KA. */
    val signingCertificate: X509Certificate = issueCertificate(
        subject = X500Name("CN=EUDI Testbed Wallet Provider, O=Key Attestation"),
        publicKey = signingKey.toPublicKey(),
        issuer = X500Name.getInstance(root.subjectX500Principal.encoded),
        signingKey = caKey,
        validUntil = Instant.now().plusSeconds(365L * 24 * 3600),
    )

    private val random = SecureRandom()
    private val challenges = ConcurrentHashMap<String, Pair<String, ByteArray>>()
    private val units = ConcurrentHashMap<String, EnrolledUnit>()

    /** When false every call fails: used to show that presentations never contact the WP. */
    @Volatile var online: Boolean = true

    fun unit(unitId: String): EnrolledUnit? = units[unitId]

    /** Starts activating a new Wallet Unit: its id and the challenge its attest key must carry. */
    fun startActivation(label: String): Pair<String, ByteArray> {
        ensureOnline()
        val unitId = "wu-" + UUID.randomUUID().toString().take(8)
        val challenge = ByteArray(32).also(random::nextBytes)
        challenges[unitId] = label to challenge
        return unitId to challenge
    }

    /** Verifies the attest key's chain and records the attest key for [unitId]. */
    fun completeActivation(unitId: String, akChain: List<X509Certificate>): EnrolledUnit {
        ensureOnline()
        val (label, challenge) = challenges.remove(unitId) ?: throw Refused("no activation is pending for $unitId")
        if (akChain.size < 2) throw Refused("the attest key arrived without its attestation chain")
        val ak = akChain[0]
        if (!akChain.zipWithNext().all { (child, parent) -> child.verifiesUnder(parent.publicKey) }) {
            throw Refused("the attest key's chain does not verify")
        }
        val top = akChain.last()
        if (rootKeys.none { it.encoded.contentEquals(top.publicKey.encoded) || top.verifiesUnder(it) }) {
            throw Refused("the attest key's chain does not end at a trusted attestation root")
        }
        val now = Date.from(clock())
        akChain.forEachIndexed { i, cert ->
            if (runCatching { cert.checkValidity(now) }.isFailure) {
                throw Refused("certificate $i of the attest key's chain is valid only from ${cert.notBefore} to ${cert.notAfter}")
            }
            if (cert.serialNumber.toString(16) in policy.revokedSerials) {
                throw Refused("certificate $i of the attest key's chain is revoked")
            }
        }
        val d = KeyDescription.of(ak) ?: throw Refused("the attest key's certificate carries no attestation")
        if (d.purposes != setOf(KeyDescription.PURPOSE_ATTEST_KEY)) {
            throw Refused("the key offered as attest key has purposes ${d.purposes}, not {ATTEST_KEY}: an ordinary key would sign anything")
        }
        if (akChain.drop(1).any { KeyDescription.present(it) }) {
            throw Refused("the attest key is vouched for by a certificate that itself carries an attestation: only the first attestation from the root was written by the platform")
        }
        if (d.origin != KeyDescription.ORIGIN_GENERATED) {
            throw Refused("the attest key was not generated in secure hardware (origin ${KeyDescription.originName(d.origin)})")
        }
        if (d.securityLevel !in HARDWARE || d.attestationSecurityLevel != d.securityLevel) {
            throw Refused("the attest key is not held by secure hardware (security level ${d.securityLevel})")
        }
        if (!d.challenge.contentEquals(challenge)) {
            throw Refused("the attest key does not carry this activation's challenge")
        }
        if (policy.requireVerifiedBoot && d.rootOfTrust?.verified != true) {
            throw Refused("the device does not have a locked bootloader and verified boot (${d.rootOfTrust ?: "no root of trust"})")
        }
        val app = d.applicationId
        policy.trustedApps?.let { apps ->
            if (app == null || apps.none { it.packageName in app.packageNames && it.signatureDigest in app.signatureDigests }) {
                throw Refused("the attest key belongs to ${app?.packageNames ?: "an unnamed app"}, not a trusted wallet app")
            }
        }
        val unit = EnrolledUnit(
            unitId = unitId,
            label = label,
            attestKey = ak.publicKey,
            attestKeyThumbprint = ak.publicKey.spkiThumbprint(),
            securityLevel = d.securityLevel,
            packageNames = app?.packageNames.orEmpty(),
            activatedAt = clock(),
            chain = akChain,
        )
        units[unitId] = unit
        return unit
    }

    /**
     * A KA over the keys of [chains], for the Wallet Unit [unitId], or [Refused] with the first
     * key that is not under the attest key recorded for that unit.
     */
    fun keyAttestation(
        unitId: String,
        chains: List<List<X509Certificate>>,
        nonce: String? = null,
        status: KeyStorageStatusEntry? = null,
        lifetimeSeconds: Long = 300,
    ): SignedJWT {
        ensureOnline()
        val unit = units[unitId] ?: throw Refused("$unitId is not an activated Wallet Unit")
        if (chains.isEmpty()) throw Refused("no keys to attest")
        val keys = chains.map { verifyUnderAttestKey(unit, it) }

        val now = clock()
        val claims = JWTClaimsSet.Builder()
            .issuer(id)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(lifetimeSeconds)))
            .claim("attested_keys", keys.map { it.toJSONObject() })
            .claim("key_storage", listOf("iso_18045_high"))
            .claim("user_authentication", listOf("iso_18045_high"))
            .claim("certification", "https://localhost/eudi-testbed/certification")
            .apply {
                if (status != null) {
                    claim(
                        "key_storage_status",
                        mapOf(
                            "status" to mapOf("status_list" to mapOf("idx" to status.index, "uri" to status.uri)),
                            "exp" to now.plus(STATUS_VALIDITY).epochSecond,
                        ),
                    )
                }
                if (nonce != null) claim("nonce", nonce)
            }
            .build()
        return SignedJWT(
            JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(JOSEObjectType("key-attestation+jwt"))
                .x509CertChain(listOf(signingCertificate.asX5cEntry()))
                .build(),
            claims,
        ).apply { sign(ECDSASigner(signingKey)) }
    }

    /**
     * The check that makes a KA evidence of co-residence: the key's certificate is signed by
     * the attest key recorded at activation and says the key was generated, not imported, at
     * that attest key's security level. The rest of the chain is not re-validated: it was
     * checked at activation, and its platform certificates may have expired since.
     */
    private fun verifyUnderAttestKey(unit: EnrolledUnit, chain: List<X509Certificate>): ECKey {
        val leaf = chain.firstOrNull() ?: throw Refused("a key arrived without its certificate")
        val key = runCatching { ECKey.parse(leaf).bare() }.getOrNull() ?: throw Refused("a key is not a P-256 key")
        val label = key.computeThumbprint().toString().take(12)
        if (!leaf.verifiesUnder(unit.attestKey)) {
            throw Refused("key $label is not attested by the attest key recorded for ${unit.label}: it was not generated in that Wallet Unit's WSCD")
        }
        val d = KeyDescription.of(leaf) ?: throw Refused("key $label carries no attestation")
        if (d.origin != KeyDescription.ORIGIN_GENERATED) {
            throw Refused("key $label was not generated in the WSCD (origin ${KeyDescription.originName(d.origin)})")
        }
        if (KeyDescription.PURPOSE_ATTEST_KEY in d.purposes) throw Refused("key $label is an attest key, not a device key")
        if (d.securityLevel != unit.securityLevel || d.attestationSecurityLevel != unit.securityLevel) {
            throw Refused("key $label lives at security level ${d.securityLevel}, its attest key at ${unit.securityLevel}")
        }
        if (policy.requireVerifiedBoot && d.rootOfTrust?.verified != true) {
            throw Refused("key $label was generated on a device without verified boot")
        }
        if (chain.any { it.serialNumber.toString(16) in policy.revokedSerials }) {
            throw Refused("a certificate in the chain of key $label is revoked")
        }
        return key
    }

    private fun ensureOnline() {
        if (!online) throw Refused("the Wallet Provider is offline")
    }

    private companion object {
        val HARDWARE = setOf(KeyDescription.SECURITY_LEVEL_TEE, KeyDescription.SECURITY_LEVEL_STRONGBOX)
    }
}

internal fun X509Certificate.verifiesUnder(key: PublicKey): Boolean = runCatching { verify(key) }.isSuccess

/** SHA-256 over the encoded public key, base64url. */
internal fun PublicKey.spkiThumbprint(): String =
    Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(encoded)).toString()
