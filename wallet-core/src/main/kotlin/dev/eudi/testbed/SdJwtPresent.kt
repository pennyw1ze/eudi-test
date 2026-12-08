package dev.eudi.testbed

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.jwk.ECKey
import eu.europa.ec.eudi.sdjwt.DefaultSdJwtOps
import eu.europa.ec.eudi.sdjwt.NimbusSdJwtOps
import kotlinx.serialization.json.contentOrNull
import java.util.Date
import eu.europa.ec.eudi.openid4vp.dcql.ClaimPath as DcqlClaimPath
import eu.europa.ec.eudi.openid4vp.dcql.ClaimPathElement as DcqlClaimPathElement
import eu.europa.ec.eudi.sdjwt.vc.ClaimPath as SdJwtClaimPath
import eu.europa.ec.eudi.sdjwt.vc.ClaimPathElement as SdJwtClaimPathElement

/**
 * Build an SD-JWT VC presentation: select the requested disclosures and append a key
 * binding JWT (the holder's proof of possession) over the verifier's nonce and audience.
 *
 * The selection of disclosures and the `sd_hash` the key binding commits to are computed
 * here, from [raw] — so whoever calls this holds the credential. The only secret operation
 * is signing the key binding JWT, which is delegated to [kbSigner]; [kbPublicKey] is the
 * matching PUBLIC key, written into the key binding header.
 *
 * Passing a local [com.nimbusds.jose.crypto.ECDSASigner] over the device private key gives
 * the ordinary single-wallet behaviour. Passing a [RemoteKbSigner] delegates the signature
 * to whichever container actually holds the private key, so the private key never leaves
 * that container — this is what lets the pooling proxy assemble one response from keys held
 * by several separate holders.
 */
suspend fun buildKbSdJwtPresentation(
    kbSigner: JWSSigner,
    kbPublicKey: ECKey,
    raw: String,
    requestedPaths: List<DcqlClaimPath>,
    audience: String,
    nonce: String,
): String = with(DefaultSdJwtOps) {
    val issued = unverifiedIssuanceFrom(raw).getOrThrow()

    // An empty query means "disclose everything".
    val query = requestedPaths.mapNotNull { it.toSdJwtClaimPath() }.toSet()
    val presentation = issued.present(query)
        ?: error("The stored credential cannot satisfy the requested claims")

    val buildKbJwt = NimbusSdJwtOps.kbJwtIssuer(
        signer = kbSigner,
        signAlgorithm = JWSAlgorithm.ES256,
        publicKey = kbPublicKey,
    ) {
        audience(audience)
        claim("nonce", nonce)
        issueTime(Date())
    }

    presentation.serializeWithKeyBinding(buildKbJwt).getOrThrow()
}

/** The vct of an SD-JWT VC, read from the issuer-signed JWT payload (the part before the first `~`). */
fun readVct(raw: String): String? = runCatching {
    val payload = raw.substringBefore('~').split('.')[1]
    kotlinx.serialization.json.Json
        .parseToJsonElement(String(java.util.Base64.getUrlDecoder().decode(payload)))
        .let { it as? kotlinx.serialization.json.JsonObject }
        ?.get("vct")
        ?.let { it as? kotlinx.serialization.json.JsonPrimitive }
        ?.contentOrNull
}.getOrNull()

/** The two libraries model claim paths identically but in separate types. */
internal fun DcqlClaimPath.toSdJwtClaimPath(): SdJwtClaimPath? {
    val elements = value.map { element ->
        when (element) {
            is DcqlClaimPathElement.Claim -> SdJwtClaimPathElement.Claim(element.name)
            is DcqlClaimPathElement.ArrayElement -> SdJwtClaimPathElement.ArrayElement(element.index)
            DcqlClaimPathElement.AllArrayElements -> SdJwtClaimPathElement.AllArrayElements
        }
    }
    val head = elements.firstOrNull() ?: return null
    return SdJwtClaimPath(head, *elements.drop(1).toTypedArray())
}
