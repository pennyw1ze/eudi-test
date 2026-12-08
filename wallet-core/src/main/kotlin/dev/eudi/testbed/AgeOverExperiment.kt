package dev.eudi.testbed

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import eu.europa.ec.eudi.openid4vp.Consensus
import eu.europa.ec.eudi.openid4vp.OpenId4VPConfig
import eu.europa.ec.eudi.openid4vp.OpenId4Vp
import eu.europa.ec.eudi.openid4vp.Resolution
import eu.europa.ec.eudi.openid4vp.SupportedClientIdPrefix
import eu.europa.ec.eudi.openid4vp.VerifiablePresentation
import eu.europa.ec.eudi.openid4vp.VerifiablePresentations
import eu.europa.ec.eudi.openid4vp.VpFormatsSupported
import eu.europa.ec.eudi.openid4vp.dcql.ClaimPathElement
import eu.europa.ec.eudi.openid4vp.dcql.ClaimsQuery
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.file.Files
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.LocalDate
import java.time.Period
import java.util.Date
import java.util.UUID

/**
 * Experiment: a verifier asks for `age_over_18` and the holder is a minor. Does the wallet answer
 * (disclosing `age_over_18: false`), or refuse?
 *
 * The reference issuer's PID has no age claim, so a throwaway test issuer mints PIDs that carry one,
 * and the reference verifier is told to trust it for each transaction (`issuer_chain`). Everything
 * else is the real exchange: the reference verifier, openid4vp-kt for the request and response, and
 * the testbed's own [buildKbSdJwtPresentation] for disclosure selection and the KB-JWT.
 *
 * Two wallet matching policies are compared, because that is where wallets differ:
 *  - TESTBED: what the testbed wallet does today, select by vct and disclose the requested paths,
 *    ignoring a claims query's `values`.
 *  - EUDI: what eudi-lib-android-wallet-core v0.33.0 does (DcqlRequestProcessor.matchClaim ->
 *    multipaz 0.101.0 Claim.findMatchingClaim -> filterValueMatch): a requested claim matches only
 *    if it is present and, when the query has `values`, its value is one of them. No match means the
 *    credential is not offered at all. Emulated here for top-level claims.
 *
 * Run (from wallet-core, after `make up`): ./gradlew -q installDist, then java with the jars under
 * build/install/wallet-core/lib on the classpath and main class dev.eudi.testbed.AgeOverExperiment.
 */
object AgeOverExperiment {

    private const val PID_VCT = "urn:eudi:pid:1"
    private val today: LocalDate = LocalDate.now()

    private enum class Policy(val label: String) {
        TESTBED("testbed wallet (ignores DCQL `values`)"),
        EUDI("EUDI wallet-core matching (honours DCQL `values`)"),
    }

    /** One holder: a PID bound to a device key it holds. */
    private class Holder(val label: String, val raw: String, val deviceKey: ECKey) {
        /** The value of a top-level claim, from the issuer payload or a disclosure. */
        fun claim(name: String): JsonElement? {
            val parts = raw.split("~")
            val payload = lenientJson.parseToJsonElement(String(Base64URL(parts[0].split(".")[1]).decode())).jsonObject
            payload[name]?.let { return it }
            return parts.drop(1).filter { it.isNotBlank() }
                .map { lenientJson.parseToJsonElement(String(Base64URL(it).decode())).jsonArray }
                .firstOrNull { it.size == 3 && it[1].jsonPrimitive.content == name }
                ?.get(2)
        }
    }

    /** A test PID issuer whose PIDs carry `age_over_18`, computed from the birthdate at issuance. */
    private class AgeTestIssuer {
        val id = "https://localhost/eudi-testbed/age-test-issuer"
        private val caKey = WalletKeys.generateKey("age-ca")
        private val signingKey = WalletKeys.generateKey("age-issuer")
        private val random = SecureRandom()

        val root: X509Certificate = issueCertificate(
            subject = X500Name("CN=EUDI Testbed Age Test Root"),
            publicKey = caKey.toPublicKey(),
            issuer = X500Name("CN=EUDI Testbed Age Test Root"),
            signingKey = caKey,
            validUntil = Instant.now().plusSeconds(24 * 3600),
            ca = true,
        )

        private val certificate: X509Certificate = run {
            val now = Instant.now()
            val builder = JcaX509v3CertificateBuilder(
                X500Name.getInstance(root.subjectX500Principal.encoded),
                BigInteger(64, random),
                Date.from(now.minusSeconds(60)),
                Date.from(now.plusSeconds(24 * 3600)),
                X500Name("CN=EUDI Testbed Age Test Issuer"),
                signingKey.toPublicKey(),
            ).addExtension(
                Extension.subjectAlternativeName,
                false,
                GeneralNames(arrayOf(GeneralName(GeneralName.dNSName, "localhost"), GeneralName(GeneralName.uniformResourceIdentifier, id))),
            )
            JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(caKey.toPrivateKey())))
        }

        val rootPem: String =
            "-----BEGIN CERTIFICATE-----\n" + java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(root.encoded) +
                "\n-----END CERTIFICATE-----"

        fun issuePid(label: String, givenName: String, familyName: String, birthdate: LocalDate): Holder {
            val deviceKey = WalletKeys.generateKey("device")
            val claims: List<Pair<String, JsonPrimitive>> = listOf(
                "given_name" to JsonPrimitive(givenName),
                "family_name" to JsonPrimitive(familyName),
                "birthdate" to JsonPrimitive(birthdate.toString()),
                "age_over_18" to JsonPrimitive(Period.between(birthdate, today).years >= 18),
            )
            // Every claim selectively disclosable, as in a PID: [salt, name, value].
            val disclosures = claims.map { (name, value) ->
                val salt = Base64URL.encode(ByteArray(16).also(random::nextBytes)).toString()
                Base64URL.encode(JsonArray(listOf(JsonPrimitive(salt), JsonPrimitive(name), value)).toString().toByteArray()).toString()
            }
            val now = Instant.now()
            val jwt = SignedJWT(
                JWSHeader.Builder(JWSAlgorithm.ES256)
                    .type(JOSEObjectType("dc+sd-jwt"))
                    .x509CertChain(listOf(certificate.asX5cEntry()))
                    .build(),
                JWTClaimsSet.Builder()
                    .issuer(id)
                    .issueTime(Date.from(now.minusSeconds(5)))
                    .expirationTime(Date.from(now.plusSeconds(24 * 3600)))
                    .claim("vct", PID_VCT)
                    .claim("_sd_alg", "sha-256")
                    .claim("_sd", disclosures.map { BindingAttestationIssuer.digest(it) }.shuffled(random))
                    // The holder's public JWK as the reference issuer writes it: with its kid, which
                    // the KB-JWT header repeats and the verifier's key selector matches on.
                    .claim("cnf", mapOf("jwk" to deviceKey.toPublicJWK().toJSONObject()))
                    .build(),
            ).apply { sign(ECDSASigner(signingKey)) }
            return Holder(label, jwt.serialize() + "~" + disclosures.joinToString("~") + "~", deviceKey)
        }
    }

    private data class Scenario(val title: String, val holder: Holder, val requireTrue: Boolean, val policy: Policy)

    private fun ageQuery(requireTrue: Boolean): JsonObject = buildJsonObject {
        putJsonArray("credentials") {
            addJsonObject {
                put("id", "pid")
                put("format", "dc+sd-jwt")
                putJsonObject("meta") { putJsonArray("vct_values") { add(PID_VCT) } }
                putJsonArray("claims") {
                    addJsonObject {
                        putJsonArray("path") { add("age_over_18") }
                        if (requireTrue) putJsonArray("values") { add(true) }
                    }
                }
            }
        }
    }

    /** The EUDI wallet-core rule for one claims query (multipaz filterValueMatch), top-level paths only. */
    private fun eudiMatches(holder: Holder, query: ClaimsQuery): Pair<Boolean, String> {
        val name = (query.path.value.singleOrNull() as? ClaimPathElement.Claim)?.name
            ?: return false to "path ${query.path} is not a top-level claim (not emulated)"
        val value = holder.claim(name) ?: return false to "the credential has no '$name' claim"
        val values = query.values ?: return true to "'$name' present (= $value), no `values` constraint"
        return if (values.contains(value)) true to "'$name' = $value is in values $values"
        else false to "'$name' = $value is not in values $values, so the claim does not match and the credential is not offered"
    }

    /** The disclosures carried by an SD-JWT presentation, as name = value. */
    private fun disclosed(sdJwt: String): List<String> =
        sdJwt.split("~").drop(1).dropLast(1).filter { it.isNotBlank() }.map {
            val d = lenientJson.parseToJsonElement(String(Base64URL(it).decode())).jsonArray
            "${d[1].jsonPrimitive.content} = ${d[2]}"
        }

    @JvmStatic
    fun main(args: Array<String>) = runBlocking {
        val session = SessionLog()
        val sink = TraceSink(session)
        val registry = Registry(CryptoSink(session))
        val verifierRef = registry.verifier(null)
        val verifierDriver = VerifierDriver(sink)
        val config = OpenId4VPConfig(
            vpFormatsSupported = VpFormatsSupported(sdJwtVc = VpFormatsSupported.SdJwtVc.HAIP),
            supportedClientIdPrefixes = listOf(SupportedClientIdPrefix.X509SanDns { _ -> true }),
        )

        val issuer = AgeTestIssuer()
        val minor = issuer.issuePid("minor", "Luca", "Rossi", today.minusYears(16).minusDays(30))
        val adult = issuer.issuePid("adult", "Anna", "Bianchi", today.minusYears(30))
        println("== Test issuer minted two PIDs (vct $PID_VCT), today = $today")
        for (h in listOf(minor, adult)) {
            println("   ${h.label}: birthdate = ${h.claim("birthdate")}, age_over_18 = ${h.claim("age_over_18")}")
        }

        val scenarios = listOf(
            Scenario("1a  minor, verifier asks age_over_18 (no values)", minor, requireTrue = false, Policy.TESTBED),
            Scenario("1b  minor, verifier asks age_over_18 (no values)", minor, requireTrue = false, Policy.EUDI),
            Scenario("2a  minor, verifier asks age_over_18 with values [true]", minor, requireTrue = true, Policy.TESTBED),
            Scenario("2b  minor, verifier asks age_over_18 with values [true]", minor, requireTrue = true, Policy.EUDI),
            Scenario("3   adult (control), age_over_18 with values [true]", adult, requireTrue = true, Policy.EUDI),
        )

        val report = mutableListOf<JsonObject>()
        for (s in scenarios) {
            val flowId = "age-${UUID.randomUUID().toString().take(8)}"
            val client = tracedHttpClient(flowId, sink)
            try {
                val transaction = verifierDriver.initTransaction(
                    client, flowId, ageQuery(s.requireTrue), UUID.randomUUID().toString(), verifierRef, issuer.rootPem,
                )
                val openId4Vp = OpenId4Vp.overRedirects(config, client)
                val resolved = when (val r = openId4Vp.resolveRequestUri(verifierDriver.authorizationRequestUri(transaction))) {
                    is Resolution.Success -> r.requestObject
                    is Resolution.Invalid -> error("wallet rejected the request: ${r.error}")
                }
                val credentialQuery = resolved.query.credentials.value.single()
                val claimsQueries = credentialQuery.claims.orEmpty()

                // The wallet's matching decision: the crux of the experiment.
                val (offered, why) = when (s.policy) {
                    Policy.TESTBED -> true to "credential selected by vct; claims-query `values` not evaluated"
                    Policy.EUDI -> claimsQueries.map { eudiMatches(s.holder, it) }
                        .let { rs -> rs.all { it.first } to rs.joinToString("; ") { it.second } }
                }

                val vpToken = if (offered) {
                    buildKbSdJwtPresentation(
                        kbSigner = ECDSASigner(s.holder.deviceKey),
                        kbPublicKey = s.holder.deviceKey.toPublicJWK(),
                        raw = s.holder.raw,
                        requestedPaths = claimsQueries.map { it.path },
                        audience = resolved.client.id.clientId,
                        nonce = resolved.nonce,
                    )
                } else {
                    null
                }
                // No matching credential: the wallet has nothing to present, and the only answer it can
                // give is a refusal (OpenID4VP error response, access_denied).
                val consensus = if (vpToken != null) {
                    Consensus.PositiveConsensus(VerifiablePresentations(mapOf(credentialQuery.id to listOf(VerifiablePresentation.Generic(vpToken)))))
                } else {
                    Consensus.NegativeConsensus
                }
                val outcome = openId4Vp.dispatch(resolved, consensus, encryptionParameters = null)
                val stored = verifierDriver.walletResponse(client, flowId, transaction.transactionId, verifierRef)
                val rejection = sink.since(0, flowId)
                    .lastOrNull { it.kind == "http" && (it.status ?: 0) >= 400 && !it.responseBody.isNullOrBlank() }
                    ?.responseBody?.trim()?.take(300)

                val storedVp = (stored as? JsonObject)?.get("vp_token")?.jsonObject?.get("pid")?.jsonArray?.firstOrNull()?.jsonPrimitive?.content
                println("\n== ${s.title}")
                println("   wallet policy : ${s.policy.label}")
                println("   DCQL claims   : ${claimsQueries.joinToString { "path=${it.path}" + (it.values?.let { v -> " values=$v" } ?: "") }}")
                println("   wallet match  : ${if (offered) "MATCH" else "NO MATCH"} ($why)")
                println("   wallet sends  : ${vpToken?.let { "vp_token, disclosures ${disclosed(it)}" } ?: "error response (access_denied), no credential"}")
                println("   verifier      : $outcome" + (rejection?.let { " | $it" } ?: ""))
                println("   RP reads back : ${storedVp?.let { "vp_token with ${disclosed(it)}" } ?: stored.toString().take(300)}")

                report += buildJsonObject {
                    put("scenario", s.title)
                    put("policy", s.policy.name)
                    put("holder", s.holder.label)
                    put("dcql", ageQuery(s.requireTrue))
                    put("walletMatched", offered)
                    put("walletReason", why)
                    vpToken?.let { put("vpToken", it) }
                    put("dispatchOutcome", outcome.toString())
                    rejection?.let { put("verifierRejection", it) }
                    put("verifierStoredResponse", stored)
                }
            } finally {
                client.close()
            }
        }

        val out = session.directory.resolve("age-over-18-report.json")
        Files.createDirectories(session.directory)
        Files.writeString(out, JsonArray(report).toString())
        println("\nReport: $out")
    }
}
