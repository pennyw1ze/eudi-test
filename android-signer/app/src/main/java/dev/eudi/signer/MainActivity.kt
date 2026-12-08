package dev.eudi.signer

import android.app.Activity
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.text.method.ScrollingMovementMethod
import android.util.Base64
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.TimeUnit

/**
 * The signing oracle, as a one-screen app.
 *
 * It does exactly what the testbed's mock device does, but with a real key: generate a P-256
 * key in StrongBox (falling back to the TEE), dial the pooling proxy over a WebSocket, register
 * the PUBLIC key, and on each request sign the given bytes with the private key and return the
 * raw DER signature. The private key never leaves the device. No JOSE, no credential logic.
 *
 *  - tier 2 (USB, no internet):  adb reverse tcp:4400 tcp:4400, URL ws://127.0.0.1:4400/ws/agent
 *  - tier 3 (genuine internet):  URL wss://<your-tunnel-or-host>/ws/agent
 */
class MainActivity : Activity() {

    private val alias = "eudi-pooling-device-key"
    private var webSocket: WebSocket? = null
    private val http = OkHttpClient.Builder()
        .pingInterval(20, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()

    private lateinit var log: TextView
    private lateinit var url: EditText
    private lateinit var label: EditText
    private lateinit var config: EditText
    private lateinit var username: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }

        url = EditText(this).apply { setText("ws://127.0.0.1:4300/ws/agent"); hint = "proxy ws/wss URL" }
        label = EditText(this).apply { setText("phone-a"); hint = "device label" }
        config = EditText(this).apply { setText("eu.europa.ec.eudi.pid_vc_sd_jwt"); hint = "credential configuration id" }
        username = EditText(this).apply { setText("abianchi"); hint = "issuer login subject" }
        val connect = Button(this).apply { text = "Connect & register key" }
        val disconnect = Button(this).apply { text = "Disconnect & delete key" }
        log = TextView(this).apply { movementMethod = ScrollingMovementMethod(); setTextIsSelectable(true) }

        listOf(url, label, config, username, connect, disconnect, log).forEach { root.addView(it) }
        setContentView(root)

        connect.setOnClickListener { connect() }
        disconnect.setOnClickListener { disconnect() }

        // Headless config for adb-driven measurement runs:
        //   adb shell am start -n dev.eudi.signer/.MainActivity \
        //     -e url ws://127.0.0.1:4300/ws/agent -e label phone-a \
        //     -e config eu.europa.ec.eudi.pid_vc_sd_jwt -e username abianchi --ez autostart true
        intent?.getStringExtra("url")?.let { url.setText(it) }
        intent?.getStringExtra("label")?.let { label.setText(it) }
        intent?.getStringExtra("config")?.let { config.setText(it) }
        intent?.getStringExtra("username")?.let { username.setText(it) }
        if (intent?.getBooleanExtra("autostart", false) == true) connect()
    }

    private fun log(line: String) = runOnUiThread { log.append(line + "\n") }

    private fun connect() {
        try {
            val (jwk, level) = generateKey()
            log("Generated P-256 key in: $level")
            val request = Request.Builder().url(url.text.toString().trim()).build()
            webSocket = http.newWebSocket(request, object : WebSocketListener() {
                override fun onOpen(ws: WebSocket, response: Response) {
                    val register = JSONObject()
                        .put("type", "register")
                        .put("label", label.text.toString())
                        .put("securityLevel", level)
                        .put("publicKeyJwk", jwk)
                        .put("credentialConfigurationId", config.text.toString())
                        .put("username", username.text.toString())
                    ws.send(register.toString())
                    log("Connected; registered key, awaiting sign requests…")
                }

                override fun onMessage(ws: WebSocket, text: String) {
                    val msg = JSONObject(text)
                    when (msg.optString("type")) {
                        "sign" -> {
                            val reqId = msg.getString("reqId")
                            val reply = try {
                                val input = Base64.decode(msg.getString("signingInput"), Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
                                val der = sign(input)
                                log("Signed a proof of possession (${der.size} B DER)")
                                JSONObject().put("type", "signed").put("reqId", reqId)
                                    .put("signatureDer", Base64.encodeToString(der, Base64.NO_WRAP))
                            } catch (e: Exception) {
                                log("Sign error: ${e.message}")
                                JSONObject().put("type", "signed").put("reqId", reqId).put("error", e.message ?: "sign failed")
                            }
                            ws.send(reply.toString())
                        }
                        "provisioned" -> log("Proxy provisioned credential ${msg.optString("credentialId")} (${msg.optString("vct")})")
                        "error" -> log("Proxy error: ${msg.optString("message")}")
                    }
                }

                override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                    log("WebSocket failure: ${t.message}")
                }

                override fun onClosed(ws: WebSocket, code: Int, reason: String) {
                    log("WebSocket closed: $code $reason")
                }
            })
        } catch (e: Exception) {
            log("Connect failed: ${e.message}")
        }
    }

    private fun disconnect() {
        webSocket?.close(1000, "done")
        webSocket = null
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
        log("Disconnected; key deleted.")
    }

    override fun onDestroy() {
        super.onDestroy()
        disconnect()
    }

    /** Generate the device key, preferring StrongBox, and return its public JWK + reported level. */
    private fun generateKey(): Pair<JSONObject, String> {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)

        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            // Unattended runs: no per-signature biometric/PIN gate. Still a real hardware key.
            .setUserAuthenticationRequired(false)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
            .build()

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val pub = try {
            kpg.initialize(spec(true)); kpg.generateKeyPair().public as ECPublicKey
        } catch (e: StrongBoxUnavailableException) {
            kpg.initialize(spec(false)); kpg.generateKeyPair().public as ECPublicKey
        }
        return ecJwk(pub) to reportedLevel()
    }

    /** The security level the keystore actually placed the key in — reported honestly. */
    private fun reportedLevel(): String = runCatching {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val priv = ks.getKey(alias, null) as PrivateKey
        val info = KeyFactory.getInstance(priv.algorithm, "AndroidKeyStore").getKeySpec(priv, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
                else -> "UNKNOWN"
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "HARDWARE" else "SOFTWARE"
        }
    }.getOrDefault("UNKNOWN")

    private fun sign(data: ByteArray): ByteArray {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val priv = ks.getKey(alias, null) as PrivateKey
        return Signature.getInstance("SHA256withECDSA").run { initSign(priv); update(data); sign() }
    }

    /** Build a P-256 public JWK (kty/crv/x/y) the host can parse. */
    private fun ecJwk(pub: ECPublicKey): JSONObject {
        fun b64u(b: ByteArray) = Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        return JSONObject()
            .put("kty", "EC")
            .put("crv", "P-256")
            .put("x", b64u(to32(pub.w.affineX)))
            .put("y", b64u(to32(pub.w.affineY)))
    }

    /** A coordinate as a fixed 32-byte unsigned big-endian value. */
    private fun to32(v: BigInteger): ByteArray {
        val raw = v.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            raw.size < 32 -> ByteArray(32).also { System.arraycopy(raw, 0, it, 32 - raw.size, raw.size) }
            else -> raw.copyOfRange(raw.size - 32, raw.size)
        }
    }
}
