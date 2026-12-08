package dev.eudi.testbed

import com.nimbusds.jose.jwk.ECKey
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import kotlin.system.exitProcess

/** Settings of the realistic CRESTA test, read from the environment. */
data class CrestaConfig(
    /** "phone": the wscd-app instrumentations reached over adb forward; "soft": emulated WSCDs. */
    val wscd: String,
    val alicePort: Int,
    val bobPort: Int,
    /** "strongbox" or "tee". */
    val level: String,
    /** n, the copies per batch. */
    val copies: Int,
    /** Random digests added to each binding attestation. */
    val decoys: Int,
    /** Genuine combined presentations to time, per variant (each uses one index: n >= 2p + 1). */
    val presentations: Int,
    /** Port of the Trust Validator Service the issuer consults. */
    val trustPort: Int,
    val benchRuns: Int,
    val benchRepetitions: Int,
) {
    companion object {
        fun fromEnv(): CrestaConfig {
            fun env(name: String) = System.getenv(name)?.takeIf { it.isNotBlank() }
            return CrestaConfig(
                wscd = env("CRESTA_WSCD") ?: "soft",
                alicePort = env("CRESTA_ALICE_PORT")?.toInt() ?: 4501,
                bobPort = env("CRESTA_BOB_PORT")?.toInt() ?: 4502,
                level = env("CRESTA_LEVEL") ?: "strongbox",
                copies = env("CRESTA_COPIES")?.toInt() ?: 5,
                decoys = env("CRESTA_DECOYS")?.toInt() ?: 0,
                presentations = env("CRESTA_PRESENTATIONS")?.toInt() ?: 2,
                trustPort = env("CRESTA_TRUST_PORT")?.toInt() ?: 4600,
                benchRuns = env("CRESTA_BENCH_RUNS")?.toInt() ?: 4001,
                benchRepetitions = env("CRESTA_BENCH_REPETITIONS")?.toInt() ?: 3,
            )
        }
    }
}

@Serializable
data class CaseResult(
    val case: String,
    val expected: String,
    val outcome: String,
    val passed: Boolean,
    val detail: String? = null,
)

@Serializable
data class PhaseTiming(val phase: String, val holder: String, val ms: Double, val detail: String? = null)

@Serializable
data class CrestaReport(
    val startedAt: String,
    val wscd: String,
    val device: String?,
    val level: String,
    val copies: Int,
    val decoys: Int,
    val issuerTrustValidator: String,
    val cases: List<CaseResult>,
    val timings: List<PhaseTiming>,
    val cost: CostResult?,
    val remainingSimplifications: List<String>,
)

/**
 * The realistic CRESTA test: activation with a Wallet Provider, batch issuance by the
 * unmodified reference issuer to keys generated under the attest key, binding attestations as
 * SD-JWT VCs issued in advance, combined presentations to the unmodified reference verifier
 * with the Wallet Provider and the BAI offline, the pooling attacks, and the cost table.
 * Alice and Bob are two Wallet Units: with CRESTA_WSCD=phone, two copies of wscd-app on the
 * same phone, each with its own keystore namespace and attest key.
 */
class CrestaRun(private val cfg: CrestaConfig) {
    private val session = SessionLog()
    private val sink = TraceSink(session)
    private val crypto = CryptoSink(session)
    private val scanner = CryptoScanner(crypto)
    private val registry = Registry(crypto)
    private val issuance = IssuanceService(sink, scanner, registry)
    private val verifierDriver = VerifierDriver(sink)

    private val cases = mutableListOf<CaseResult>()
    private val timings = mutableListOf<PhaseTiming>()

    suspend fun run(): CrestaReport {
        val softPki = if (cfg.wscd == "soft") SoftAttestationPki() else null
        val roots = softPki?.let { listOf(it.root) } ?: googleRoots()
        val policy = AttestationPolicy(
            revokedSerials = revokedSerials(),
            trustedApps = if (softPki != null) setOf(AttestationAuthority.TESTBED_WALLET_APP) else wscdApps(),
        )
        val wp = WalletProviderService(roots, policy)
        val bai = BindingAttestationIssuer(listOf(wp.root))
        val check = BindingAttestationCheck(listOf(bai.root))
        val trust = TrustValidatorServer(cfg.trustPort, wp.root).also { it.start() }

        val wscdA = openWscd("Alice", cfg.alicePort, softPki)
        val wscdB = openWscd("Bob", cfg.bobPort, softPki)
        val device = (wscdA as? PhoneWscd)?.info?.let {
            "${it["manufacturer"]} ${it["model"]}, Android ${it["release"]} (API ${it["sdk"]}), StrongBox ${it["strongbox"]}, app attest keys ${it["app_attest_keys"]}"
                .replace("\"", "")
        }
        val level = if (wscdA is PhoneWscd && wscdA.info["strongbox"].toString() != "true") "tee" else cfg.level
        println("\n  CRESTA realistic test: WSCD ${cfg.wscd}${device?.let { " ($it)" } ?: ""}, level $level, n = ${cfg.copies}\n")

        val alice = CrestaWallet("Alice", wscdA, wp, registry.addWalletUnit("Alice").id)
        val bob = CrestaWallet("Bob", wscdB, wp, registry.addWalletUnit("Bob").id)

        // Phase 1: activation.
        val aliceActivation = phase("activation", alice) { alice.activate(level) }
        phase("activation", bob) { bob.activate(level) }
        timings += PhaseTiming("attest key generation", alice.label, aliceActivation.genMs, "in the WSCD, as reported by it")
        step("Activated Alice (${alice.unit.unitId}) and Bob (${bob.unit.unitId}): distinct attest keys " +
            "${alice.unit.attestKeyThumbprint.take(10)}… and ${bob.unit.attestKeyThumbprint.take(10)}…")

        // Phases 2 and 3: paired key generation and batch issuance by the reference issuer.
        issue(alice, PID_CONFIG, "abianchi")
        issue(alice, DEGREE_CONFIG, "abianchi")
        issue(bob, DEGREE_CONFIG, "jkowalski")
        val keygen = alice.keyGenMs + bob.keyGenMs
        timings += PhaseTiming("device key generation (median, per key)", "both", keygen.sorted()[keygen.size / 2], "${keygen.size} keys")

        // The issuer's trust list of Wallet Providers.
        val untrusted = issuance.issue(
            IssuanceRequest(walletUnitId = alice.registryUnitId, credentialConfigurationId = PID_CONFIG, username = "abianchi", copies = 1),
        )
        val trustActive = trust.trusted.get() > 0
        record(
            "Issuer: KA signed by a Wallet Provider that is not on its trusted list",
            "refused",
            if (untrusted.status == "issued") "issued" else "refused",
            untrusted.error?.take(300) ?: "the testbed's self-signed KA was accepted",
        )

        // Phase 4: binding attestations, issued in advance.
        val (aliceKa, aliceBas) = phase("KA + binding attestations", alice) { alice.obtainBindingAttestations(bai, cfg.decoys) }
        phase("KA + binding attestations", bob) { bob.obtainBindingAttestations(bai, cfg.decoys) }
        step("Alice holds ${aliceBas.size} binding attestations (one KA over ${alice.batches.values.sumOf { it.size }} keys); " +
            "issued BA ${aliceBas.first().issued.length} B, ${aliceBas.first().entries} digests")

        // Presentations: the Wallet Provider and the BAI are not reachable.
        wp.online = false
        bai.online = false
        val presenter = CrestaPresenter(sink, verifierDriver, registry.verifier(null), check, issuerChainPem(bai))

        var genuineA: CrestaPresentation? = null
        var genuineB: CrestaPresentation? = null
        for (variant in listOf("A", "B")) repeat(cfg.presentations) { k ->
            val i = alice.takeIndex()
            val holderBound = variant == "B"
            val p = presenter.present(
                label = "genuine $variant${k + 1} (index $i)",
                query = CrestaPresenter.dcql(withBindingAttestation = holderBound),
                answer = { vct -> alice to alice.copy(vct, i) },
                bindingAttestation = { keys, nonce, audience ->
                    if (holderBound) alice.presentHolderBound(i, keys, nonce, audience) else alice.bindingAttestation(i).present(keys)
                },
                baInVpToken = holderBound,
            )
            timings += PhaseTiming("combined presentation, end to end, variant $variant", alice.label, p.totalMs, "index $i")
            timings += PhaseTiming("relying-party binding check (steps 2 and 3)", alice.label, p.checkMs, "variant $variant, index $i")
            record("Genuine presentation $variant${k + 1}: PID + degree + BA (${variantText(variant)}), WP and BAI offline",
                "accepted", p.verdictText(), p.detailText())
            if (p.accepted) {
                if (holderBound) genuineB = p else genuineA = p
            }
        }
        val signs = alice.signMs.toList()
        if (signs.isNotEmpty()) timings += PhaseTiming("WSCD signature, as seen by the wallet (median)", alice.label, signs.sorted()[signs.size / 2], "${signs.size} signatures")

        // Pooling: Alice's PID and Bob's degree in one response.
        val ia = alice.takeIndex()
        val ib = bob.takeIndex()
        val pool: (String) -> Pair<CrestaWallet, HeldCopy> = { vct ->
            if (vct == PID_VCT) alice to alice.copy(PID_VCT, ia) else bob to bob.copy(DEGREE_VCT, ib)
        }
        val alicePidKey = alice.copy(PID_VCT, ia).key
        val aliceDegreeKey = alice.copy(DEGREE_VCT, ia).key
        val bobDegreeKey = bob.copy(DEGREE_VCT, ib).key

        val withoutCresta = presenter.present("pool, relying party without CRESTA", CrestaPresenter.dcql(false), pool, { _, _, _ -> null }, false)
        record("Pool (Alice's PID, Bob's degree) to a relying party without CRESTA", "accepted (the attack)",
            if (withoutCresta.verifierAccepted) "accepted" else "rejected", withoutCresta.verifierReason)
        val alicePid = listOf(alicePidKey.publicKey)
        val aliceBoth = listOf(alicePidKey.publicKey, aliceDegreeKey.publicKey)
        poolCase(presenter, "A", "Pool with no BA", pool) { _, _, _ -> null }
        poolCase(presenter, "A", "Pool with Alice's BA, disclosing her PID key", pool) { _, _, _ -> alice.bindingAttestation(ia).present(alicePid) }
        poolCase(presenter, "A", "Pool with Alice's BA, disclosing her own PID and degree keys", pool) { _, _, _ ->
            alice.bindingAttestation(ia).present(aliceBoth)
        }
        poolCase(presenter, "A", "Pool with Bob's BA, disclosing his degree key", pool) { _, _, _ ->
            bob.bindingAttestation(ib).present(listOf(bobDegreeKey.publicKey))
        }
        poolCase(presenter, "B", "Pool with no BA", pool) { _, _, _ -> null }
        poolCase(presenter, "B", "Pool with Alice's holder-bound BA, disclosing her PID key", pool) { _, nonce, audience ->
            alice.presentHolderBound(ia, alicePid, nonce, audience)
        }
        poolCase(presenter, "B", "Pool with Alice's holder-bound BA, disclosing her own PID and degree keys", pool) { _, nonce, audience ->
            alice.presentHolderBound(ia, aliceBoth, nonce, audience)
        }

        // Attacks on the Wallet Provider and the BAI, which are back online.
        wp.online = true
        bai.online = true
        refusal("WP: KA for Alice's unit over her PID key and Bob's degree key") {
            wp.keyAttestation(alice.unit.unitId, listOf(alicePidKey.chain, bobDegreeKey.chain))
        }
        refusal("WP: KA for Bob's unit over his degree key and Alice's PID key") {
            wp.keyAttestation(bob.unit.unitId, listOf(bobDegreeKey.chain, alicePidKey.chain))
        }
        refusal("BAI: Alice's genuine KA, binding attestation requested over her key and Bob's") {
            val ka = wp.keyAttestation(alice.unit.unitId, listOf(alicePidKey.chain))
            bai.issue(ka.serialize(), listOf(listOf(alicePidKey.publicKey, bobDegreeKey.publicKey)))
        }
        val ordinary = alice.generate(1, "attacker", underAttestKey = false).single()
        val forged = certify(alice.wscd, ordinary.alias, bobDegreeKey.publicKey.toPublicKey(),
            issuer = alicePidKey.chain[1], extension = alicePidKey.chain[0])
        refusal("WP: Bob's key in a certificate signed by an ordinary key of Alice, placed under her attest key") {
            wp.keyAttestation(alice.unit.unitId, listOf(alicePidKey.chain, listOf(forged) + alicePidKey.chain.drop(1)))
        }
        refusal("WP: the same certificate, chained to the ordinary key's own attestation") {
            wp.keyAttestation(alice.unit.unitId, listOf(alicePidKey.chain, listOf(forged) + ordinary.chain))
        }
        refusal("WP activation: an ordinary key offered as attest key") {
            val (unitId, _) = wp.startActivation("Mallory")
            wp.completeActivation(unitId, ordinary.chain)
        }
        refusal("WP activation: a software attest key vouched for by an ordinary key (first-occurrence rule)") {
            val (unitId, challenge) = wp.startActivation("Mallory")
            val fake = WalletKeys.generateKey("fake-attest-key")
            val description = KeyDescription(
                securityLevel = KeyDescription.SECURITY_LEVEL_STRONGBOX,
                challenge = challenge,
                purposes = setOf(KeyDescription.PURPOSE_ATTEST_KEY),
                origin = KeyDescription.ORIGIN_GENERATED,
                rootOfTrust = RootOfTrust.LOCKED_VERIFIED,
                applicationId = KeyDescription.of(ordinary.chain[0])?.applicationId,
            )
            val fakeAk = certify(alice.wscd, ordinary.alias, fake.toPublicKey(), issuer = ordinary.chain[0], description = description)
            wp.completeActivation(unitId, listOf(fakeAk) + ordinary.chain)
        }
        refusal("WP activation: Alice's attest key chain replayed for a new activation") {
            val (unitId, _) = wp.startActivation("Mallory")
            wp.completeActivation(unitId, aliceActivation.chain)
        }

        // The cost table, on the artifacts of the last accepted genuine presentation.
        val cost = genuineA?.let { p ->
            println("  Measuring the relying party's cost (${cfg.benchRuns} runs x ${cfg.benchRepetitions})…")
            val keys = listOf(p.presented.getValue("pid"), p.presented.getValue("degree")).map { BindingAttestationCheck.cnfKey(it)!! }
            CrestaBench.run(
                plain = p,
                holderBound = genuineB,
                bindingCheck = check,
                sizeOf = { k -> bai.mint(listOf(keys), k).single().present(keys).toByteArray().size },
                runs = cfg.benchRuns,
                repetitions = cfg.benchRepetitions,
            )
        }

        trust.stop()
        listOf(wscdA, wscdB).forEach { it.close() }
        return CrestaReport(
            startedAt = session.startedAt.toString(),
            wscd = cfg.wscd,
            device = device,
            level = level,
            copies = cfg.copies,
            decoys = cfg.decoys,
            issuerTrustValidator = if (trustActive) "active: the issuer asked the runner ${trust.trusted.get() + trust.untrusted.get()} times"
            else "not configured: the issuer never asked (start it with make cresta-up)",
            cases = cases,
            timings = timings,
            cost = cost,
            remainingSimplifications = remainingSimplifications(),
        ).also { write(it) }
    }

    private suspend fun issue(wallet: CrestaWallet, configuration: String, subject: String) {
        val started = System.nanoTime()
        val result = issuance.issue(
            IssuanceRequest(walletUnitId = wallet.registryUnitId, credentialConfigurationId = configuration, username = subject, copies = cfg.copies),
            binding = wallet.binding,
        )
        val ms = (System.nanoTime() - started) / 1e6
        if (result.status != "issued") error("issuance of $configuration to ${wallet.label} failed: ${result.error}")
        val copies = wallet.store(configuration, result.credentials)
        timings += PhaseTiming("batch issuance (n = ${cfg.copies}), end to end", wallet.label, ms, configuration)
        step("${wallet.label}: ${copies.size} copies of ${copies.first().vct} issued, each bound to a key generated in the WSCD ($subject)")
    }

    private suspend fun poolCase(
        presenter: CrestaPresenter,
        variant: String,
        name: String,
        pool: (String) -> Pair<CrestaWallet, HeldCopy>,
        ba: (List<ECKey>, String, String) -> String?,
    ) {
        val holderBound = variant == "B"
        val p = presenter.present(name, CrestaPresenter.dcql(holderBound), pool, ba, holderBound)
        record("$name (${variantText(variant)})", "rejected", p.verdictText(), p.detailText())
    }

    private fun variantText(variant: String) =
        if (variant == "B") "variant B, holder-bound BA in the vp_token" else "variant A, BA to the relying party's check"

    private inline fun refusal(name: String, block: () -> Unit) {
        val outcome = runCatching { block() }
        val refused = outcome.exceptionOrNull() as? Refused
        record(name, "refused", if (refused != null) "refused" else if (outcome.isSuccess) "issued" else "error",
            refused?.message ?: outcome.exceptionOrNull()?.toString())
    }

    private fun record(case: String, expected: String, outcome: String, detail: String? = null) {
        val passed = outcome == expected.substringBefore(" (")
        cases += CaseResult(case, expected, outcome, passed, detail)
        println("  ${if (passed) "PASS" else "FAIL"}  $case: $outcome" + (detail?.let { "\n          $it" } ?: ""))
    }

    private inline fun <T> phase(name: String, wallet: CrestaWallet, block: () -> T): T {
        val started = System.nanoTime()
        return block().also { timings += PhaseTiming(name, wallet.label, (System.nanoTime() - started) / 1e6) }
    }

    private fun step(text: String) = println("  ..    $text")

    private fun CrestaPresentation.verdictText(): String = if (accepted) "accepted" else "rejected"

    private fun CrestaPresentation.detailText(): String =
        "reference verifier: ${if (verifierAccepted) "accepted" else "rejected (${verifierReason?.take(200)})"}; " +
            "binding check: ${if (binding.accepted) "accepted" else "rejected (${binding.reason})"}; " +
            "${when { bindingAttestation == null -> "no BA"; baInVpToken -> "BA in the vp_token"; else -> "BA to the relying party's check only" }}; " +
            "${"%.0f".format(totalMs)} ms"

    /**
     * The issuer roots the relying party trusts in this test, passed to the reference verifier
     * as `issuer_chain`: the reference issuer's root (public, in its sample keystore) and the
     * BAI's. A binding attestation from any other issuer then fails the verifier's own check.
     */
    private fun issuerChainPem(bai: BindingAttestationIssuer): String {
        val issuerRoot = runCatching {
            val store = KeyStore.getInstance("JKS")
            Files.newInputStream(Path.of(ISSUER_KEYSTORE)).use { store.load(it, "keys".toCharArray()) }
            store.getCertificate("issuance root") as X509Certificate
        }.getOrElse { error("cannot read the reference issuer's root from $ISSUER_KEYSTORE: ${it.message}") }
        return listOf(issuerRoot, bai.root).joinToString("\n") { it.pem() }
    }

    private fun openWscd(label: String, port: Int, pki: SoftAttestationPki?): Wscd =
        if (pki != null) SoftWscd(label, pki)
        else runCatching { PhoneWscd(label, port) }.getOrElse {
            throw IllegalStateException("cannot reach the WSCD of $label on 127.0.0.1:$port (${it.message}); run scripts/cresta-phone.sh start first", it)
        }

    private fun write(report: CrestaReport) {
        val dir = session.directory
        Files.createDirectories(dir)
        val json = Json { prettyPrint = true; encodeDefaults = true }
        Files.writeString(dir.resolve("cresta-report.json"), json.encodeToString(CrestaReport.serializer(), report))
        Files.writeString(dir.resolve("cresta-report.md"), markdown(report))
        println("\n  Report: ${dir.resolve("cresta-report.md")}\n")
    }

    private fun markdown(r: CrestaReport): String = buildString {
        appendLine("# CRESTA realistic test, ${r.startedAt}")
        appendLine()
        appendLine("- WSCD: ${r.wscd}${r.device?.let { " ($it)" } ?: ""}, level ${r.level}")
        appendLine("- n = ${r.copies} copies per batch, ${r.decoys} decoy digests per binding attestation")
        appendLine("- variant A: the binding attestation has no holder key and goes to the relying party's check (steps 2 and 3); " +
            "variant B: it is bound to a holder key of its own and travels in the vp_token, where the reference verifier verifies it")
        appendLine("- issuer's Trust Validator: ${r.issuerTrustValidator}")
        appendLine()
        appendLine("| Case | Expected | Outcome | |")
        appendLine("|---|---|---|---|")
        r.cases.forEach { appendLine("| ${it.case} | ${it.expected} | ${it.outcome} | ${if (it.passed) "ok" else "**FAIL**"} |") }
        appendLine()
        appendLine("| Phase | Holder | ms | |")
        appendLine("|---|---|---:|---|")
        r.timings.forEach { appendLine("| ${it.phase} | ${it.holder} | ${"%.1f".format(it.ms)} | ${it.detail ?: ""} |") }
        r.cost?.let { c ->
            fun med(l: List<Double>) = "%.3f".format(l.sorted()[l.size / 2])
            appendLine()
            appendLine("Cost (${c.runs} runs, ${c.repetitions} repetitions, ${c.cpu}, ${c.javaVersion}); medians, ms:")
            appendLine()
            appendLine("| | Baseline | With BA, variant A | With BA, variant B |")
            appendLine("|---|---:|---:|---:|")
            appendLine("| Relying-party CPU (ms) | ${med(c.baselineMs)} | ${med(c.withBindingMs)} | ${c.withHolderBoundMs?.let { med(it) } ?: "-"} |")
            appendLine("| ECDSA verifications | ${c.baselineSignatureVerifications} | ${c.withBindingSignatureVerifications} | ${c.withHolderBoundSignatureVerifications} |")
            appendLine("| Presentation size (B) | ${c.baselineBytes} | ${c.baselineBytes + c.bindingAttestationBytes} | " +
                "${c.holderBoundAttestationBytes?.let { c.baselineBytes + it } ?: "-"} |")
            appendLine()
            appendLine("One ES256 verification: ${med(c.es256VerifyMs)} ms; binding check alone: ${med(c.bindingCheckMs)} ms.")
            appendLine("Presented BA size by decoys: ${c.bindingAttestationBytesByDecoys}.")
        }
        appendLine()
        appendLine("Remaining simplifications:")
        r.remainingSimplifications.forEach { appendLine("- $it") }
    }

    private fun remainingSimplifications(): List<String> = listOfNotNull(
        if (cfg.wscd == "soft") "the WSCDs are emulated (CRESTA_WSCD=phone uses the phone)" else null,
        "the wallet app runs on the desktop; the phone is the WSCD only, reached over USB",
        "Alice and Bob are two apps on the same phone: two keystore namespaces and two attest keys, not two devices",
        "device keys need no user authentication, so that the test runs unattended, although the KA states iso_18045_high",
        "the Wallet Instance Attestation (client attestation) is still self-signed by the wallet; the realm trusts any",
        "the Wallet Provider does not authenticate the Wallet Unit that asks for a KA; it relies on the attest key",
        "the reference verifier demands a key-binding JWT for every SD-JWT VC (it ignores require_cryptographic_holder_binding), " +
            "so a binding attestation without holder key (variant A) is checked by the relying party's extension only",
    )

    companion object {
        const val PID_CONFIG = "eu.europa.ec.eudi.pid_vc_sd_jwt"
        const val DEGREE_CONFIG = "urn:eu.europa.ec.eudi:learning:credential:1:dc+sd-jwt-compact"
        const val PID_VCT = "urn:eudi:pid:1"
        const val DEGREE_VCT = "urn:eu.europa.ec.eudi:learning:credential:1"
        const val ISSUER_KEYSTORE = "vendor/eudi-srv-pid-issuer/docker-compose/pid-issuer/issuer-keys.jks"

        /** Google's hardware attestation roots, cached by the attest-key probe. */
        fun googleRoots(): List<X509Certificate> {
            val text = Files.readString(Path.of("attestkey-probe/google_roots.json"))
            val factory = CertificateFactory.getInstance("X.509")
            return (lenientJson.parseToJsonElement(text) as kotlinx.serialization.json.JsonArray).map {
                factory.generateCertificate((it as kotlinx.serialization.json.JsonPrimitive).content.byteInputStream()) as X509Certificate
            }
        }

        /** Google's attestation status list, if the probe cached it. */
        fun revokedSerials(): Set<String> =
            runCatching { AttestationStatusList.revokedSerials(Files.readString(Path.of("attestkey-probe/attestation_status.json"))) }
                .getOrDefault(emptySet())

        /** The two wscd-app copies, signed with this machine's debug key. */
        fun wscdApps(): Set<TrustedApp>? = runCatching {
            val store = KeyStore.getInstance(java.io.File(System.getProperty("user.home"), ".android/debug.keystore"), "android".toCharArray())
            val cert = store.getCertificate("androiddebugkey")
            val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded).toHexString()
            setOf(TrustedApp("dev.eudi.wscd", digest), TrustedApp("dev.eudi.wscd2", digest))
        }.getOrNull()

        /**
         * A certificate over [subjectKey] signed inside a WSCD by key [signerAlias]: what an attacker
         * can make with an ordinary hardware key. It copies the attestation extension of
         * [extension] or carries [description].
         */
        fun certify(
            wscd: Wscd,
            signerAlias: String,
            subjectKey: PublicKey,
            issuer: X509Certificate,
            extension: X509Certificate? = null,
            description: KeyDescription? = null,
        ): X509Certificate {
            val now = Instant.now()
            val builder = JcaX509v3CertificateBuilder(
                X500Name.getInstance(issuer.subjectX500Principal.encoded),
                BigInteger(64, SecureRandom()),
                Date.from(now.minusSeconds(60)),
                Date.from(now.plusSeconds(365L * 24 * 3600)),
                X500Name("CN=Android Keystore Key"),
                subjectKey,
            )
            val oid = ASN1ObjectIdentifier(KeyDescription.OID)
            extension?.getExtensionValue(KeyDescription.OID)?.let {
                builder.addExtension(oid, false, ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(it).octets))
            }
            description?.let { builder.addExtension(oid, false, it.toAsn1()) }
            val signer = object : ContentSigner {
                private val buffer = ByteArrayOutputStream()
                override fun getAlgorithmIdentifier(): AlgorithmIdentifier = DefaultSignatureAlgorithmIdentifierFinder().find("SHA256withECDSA")
                override fun getOutputStream(): OutputStream = buffer
                override fun getSignature(): ByteArray = wscd.sign(signerAlias, buffer.toByteArray())
            }
            return JcaX509CertificateConverter().getCertificate(builder.build(signer))
        }

        private fun X509Certificate.pem(): String =
            "-----BEGIN CERTIFICATE-----\n" + java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(encoded) +
                "\n-----END CERTIFICATE-----"
    }
}

/** Entry point for `ROLE=cresta`. */
fun runCresta() {
    val report = runCatching { runBlocking { CrestaRun(CrestaConfig.fromEnv()).run() } }
        .onFailure { println("\n  CRESTA run failed: ${it.message}"); it.printStackTrace() }
        .getOrNull()
    exitProcess(if (report != null && report.cases.all { it.passed }) 0 else 1)
}
