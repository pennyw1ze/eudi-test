package dev.eudi.testbed

import com.nimbusds.jose.jwk.ECKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The Wallet Provider, the BAI and the relying party's check of the realistic CRESTA test,
 * on emulated WSCDs and without the reference stack. The end-to-end run is `make cresta`.
 */
class CrestaComponentsTest {
    private val pki = SoftAttestationPki()
    private val wp = WalletProviderService(listOf(pki.root), AttestationPolicy(trustedApps = setOf(AttestationAuthority.TESTBED_WALLET_APP)))
    private val bai = BindingAttestationIssuer(listOf(wp.root))
    private val check = BindingAttestationCheck(listOf(bai.root))

    private fun activated(label: String): Pair<SoftWscd, EnrolledUnit> {
        val wscd = SoftWscd(label, pki)
        val (unitId, challenge) = wp.startActivation(label)
        return wscd to wp.completeActivation(unitId, wscd.activate(challenge).chain)
    }

    private fun thumbprints(keys: List<ECKey>) = keys.map { it.computeThumbprint().toString() }

    @Test
    fun `keys of one WSCD are listed in one KA and bound by one BA per index`() {
        val (wscd, unit) = activated("Alice")
        val pid = wscd.generate(3, "pid")
        val degree = wscd.generate(3, "degree")
        val ka = wp.keyAttestation(unit.unitId, (pid + degree).map { it.chain })
        val groups = (0 until 3).map { i -> listOf(pid[i].publicKey, degree[i].publicKey) }
        val bas = bai.issue(ka.serialize(), groups, decoys = 4)
        assertEquals(3, bas.size)
        assertEquals(6, bas[0].entries)
        val verdict = check.checkAgainst(thumbprints(groups[1]), bas[1].present(groups[1]))
        assertTrue(verdict.accepted, verdict.reason)
        // Disclosing only the PID key still covers a presentation of the PID alone.
        assertTrue(check.checkAgainst(thumbprints(listOf(pid[1].publicKey)), bas[1].present(listOf(pid[1].publicKey))).accepted)
    }

    @Test
    fun `the Wallet Provider refuses a key generated in another WSCD`() {
        val (alice, aliceUnit) = activated("Alice")
        val (bob, _) = activated("Bob")
        val mine = alice.generate(1, "pid").single()
        val theirs = bob.generate(1, "degree").single()
        val refused = assertFailsWith<Refused> { wp.keyAttestation(aliceUnit.unitId, listOf(mine.chain, theirs.chain)) }
        assertTrue("not attested by the attest key recorded" in refused.message!!)
    }

    @Test
    fun `the BAI refuses a key its KA does not list`() {
        val (alice, aliceUnit) = activated("Alice")
        val (bob, _) = activated("Bob")
        val mine = alice.generate(1, "pid").single()
        val theirs = bob.generate(1, "degree").single()
        val ka = wp.keyAttestation(aliceUnit.unitId, listOf(mine.chain))
        assertFailsWith<Refused> { bai.issue(ka.serialize(), listOf(listOf(mine.publicKey, theirs.publicKey))) }
    }

    @Test
    fun `the relying party rejects a BA that does not cover every presented key`() {
        val (alice, aliceUnit) = activated("Alice")
        val (bob, _) = activated("Bob")
        val pid = alice.generate(1, "pid").single()
        val degree = alice.generate(1, "degree").single()
        val bobsDegree = bob.generate(1, "degree").single()
        val ba = bai.issue(wp.keyAttestation(aliceUnit.unitId, listOf(pid.chain, degree.chain)).serialize(), listOf(listOf(pid.publicKey, degree.publicKey))).single()
        val pooled = thumbprints(listOf(pid.publicKey, bobsDegree.publicKey))
        assertFalse(check.checkAgainst(pooled, ba.present(listOf(pid.publicKey))).accepted)
        assertFalse(check.checkAgainst(pooled, ba.present(listOf(pid.publicKey, degree.publicKey))).accepted)
        assertFalse(check.checkAgainst(pooled, null).accepted)
    }

    @Test
    fun `a BA from an untrusted issuer is rejected`() {
        val (alice, aliceUnit) = activated("Alice")
        val pid = alice.generate(1, "pid").single()
        val rogue = BindingAttestationIssuer(listOf(wp.root))
        val ba = rogue.issue(wp.keyAttestation(aliceUnit.unitId, listOf(pid.chain)).serialize(), listOf(listOf(pid.publicKey))).single()
        val verdict = check.checkAgainst(thumbprints(listOf(pid.publicKey)), ba.present(listOf(pid.publicKey)))
        assertFalse(verdict.accepted)
        assertTrue("trusted BAI" in verdict.reason!!)
    }

    @Test
    fun `activation refuses an ordinary key, a stale challenge and a fake attest key`() {
        val (alice, _) = activated("Alice")
        val ordinary = alice.generate(1, "ordinary", underAttestKey = false).single()
        val (unit1, _) = wp.startActivation("Mallory")
        assertTrue("purposes" in assertFailsWith<Refused> { wp.completeActivation(unit1, ordinary.chain) }.message!!)

        val (unit2, challenge) = wp.startActivation("Mallory")
        val fake = WalletKeys.generateKey("fake-attest-key")
        val description = KeyDescription(
            securityLevel = KeyDescription.SECURITY_LEVEL_STRONGBOX,
            challenge = challenge,
            purposes = setOf(KeyDescription.PURPOSE_ATTEST_KEY),
            origin = KeyDescription.ORIGIN_GENERATED,
            rootOfTrust = RootOfTrust.LOCKED_VERIFIED,
            applicationId = AttestationAuthority.TESTBED_WALLET,
        )
        val fakeAk = CrestaRun.certify(alice, ordinary.alias, fake.toPublicKey(), issuer = ordinary.chain[0], description = description)
        val refused = assertFailsWith<Refused> { wp.completeActivation(unit2, listOf(fakeAk) + ordinary.chain) }
        assertTrue("first attestation" in refused.message!!)

        val (unit3, _) = wp.startActivation("Mallory")
        val replay = SoftWscd("Replay", pki).activate(ByteArray(32))
        assertTrue("challenge" in assertFailsWith<Refused> { wp.completeActivation(unit3, replay.chain) }.message!!)
    }

    @Test
    fun `a certificate an ordinary key signs over a foreign key is refused`() {
        val (alice, aliceUnit) = activated("Alice")
        val (bob, _) = activated("Bob")
        val pid = alice.generate(1, "pid").single()
        val ordinary = alice.generate(1, "ordinary", underAttestKey = false).single()
        val theirs = bob.generate(1, "degree").single()
        val forged = CrestaRun.certify(alice, ordinary.alias, theirs.publicKey.toPublicKey(), issuer = pid.chain[1], extension = pid.chain[0])
        assertFailsWith<Refused> { wp.keyAttestation(aliceUnit.unitId, listOf(listOf(forged) + pid.chain.drop(1))) }
        assertFailsWith<Refused> { wp.keyAttestation(aliceUnit.unitId, listOf(listOf(forged) + ordinary.chain)) }
    }

    @Test
    fun `public keys carry coordinates only`() {
        val (alice, aliceUnit) = activated("Alice")
        val key = alice.generate(1, "pid").single()
        assertEquals(setOf("kty", "crv", "x", "y"), key.publicKey.toJSONObject().keys)
        @Suppress("UNCHECKED_CAST")
        val listed = wp.keyAttestation(aliceUnit.unitId, listOf(key.chain)).jwtClaimsSet.getListClaim("attested_keys") as List<Map<String, Any>>
        assertEquals(setOf("kty", "crv", "x", "y"), listed.single().keys)
    }
}
