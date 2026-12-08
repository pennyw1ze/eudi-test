package dev.eudi.testbed

import io.ktor.client.*
import io.ktor.client.engine.okhttp.*
import io.ktor.client.plugins.websocket.*
import io.ktor.websocket.*
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import java.util.Base64

/**
 * A software stand-in for the on-device signing oracle, speaking the exact WebSocket protocol
 * the Android app will use. It lets the whole tier-2/3 path be tested with no phone, and serves
 * as the reference implementation of the protocol:
 *
 *  1. dial the proxy and send `register` with the device's PUBLIC key + reported security level;
 *  2. on each `sign` frame, sign the given bytes with the device key and return the raw DER
 *     signature in a `signed` frame;
 *  3. that's all — no JOSE, no credential logic. The host does the rest.
 *
 * The only difference in the real app is where the key lives: here a generated P-256 key in
 * [SoftwareDeviceKey]; on the phone, a StrongBox/TEE key in the AndroidKeyStore.
 */
class MockDeviceClient(
    private val device: SoftwareDeviceKey = SoftwareDeviceKey(securityLevel = Env.deviceSecurityLevel),
) {
    fun start() = runBlocking {
        val url = Env.proxyWsUrl
        println()
        println("  Mock signing device '${Env.agentLabel}' (${device.securityLevel}) dialling  ->  $url")
        println("      credential ${Env.mockCredentialConfig} as ${Env.autoLoginUser}")
        println()
        val client = HttpClient(OkHttp) { install(WebSockets) }
        try {
            client.webSocketSession(url).run {
                send(
                    Frame.Text(
                        buildJsonObject {
                            put("type", "register")
                            put("label", Env.agentLabel)
                            put("securityLevel", device.securityLevel)
                            put("publicKeyJwk", lenientJson.parseToJsonElement(device.publicKey.toJSONString()))
                            put("credentialConfigurationId", Env.mockCredentialConfig)
                            put("username", Env.autoLoginUser)
                        }.toString(),
                    ),
                )
                for (frame in incoming) {
                    if (frame !is Frame.Text) continue
                    val msg = runCatching { lenientJson.parseToJsonElement(frame.readText()).jsonObject }.getOrNull() ?: continue
                    when (msg["type"]?.jsonPrimitive?.contentOrNull) {
                        "sign" -> {
                            val reqId = msg["reqId"]?.jsonPrimitive?.contentOrNull ?: continue
                            val input = Base64.getUrlDecoder().decode(msg["signingInput"]!!.jsonPrimitive.content)
                            val reply = runCatching {
                                val der = device.signDer(input)
                                buildJsonObject {
                                    put("type", "signed"); put("reqId", reqId)
                                    put("signatureDer", Base64.getEncoder().encodeToString(der))
                                }
                            }.getOrElse {
                                buildJsonObject { put("type", "signed"); put("reqId", reqId); put("error", it.message ?: "sign failed") }
                            }
                            send(Frame.Text(reply.toString()))
                        }
                        "provisioned" -> println("  provisioned credential ${msg["credentialId"]?.jsonPrimitive?.contentOrNull} (${msg["vct"]?.jsonPrimitive?.contentOrNull})")
                        "error" -> println("  proxy error: ${msg["message"]?.jsonPrimitive?.contentOrNull}")
                    }
                }
            }
        } finally {
            client.close()
        }
    }
}

/** Entry point for `ROLE=mockdevice`. */
fun runMockDevice() = MockDeviceClient().start()
