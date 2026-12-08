package dev.eudi.wscd;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;

/**
 * The phone's WSCD as the desktop wallet sees it, one JSON request per line on a socket bound
 * to the device's loopback interface (the host reaches it with `adb forward`). Every key lives
 * in the Android Keystore of this app; nothing here ever exports a private key.
 *
 * Operations:
 *  - info: device, keystore features, aliases;
 *  - activate {challenge, level}: deletes this app's keys and generates the attest key
 *    (PURPOSE_ATTEST_KEY) in StrongBox or the TEE, attested by the platform over the Wallet
 *    Provider's challenge; returns its chain;
 *  - generate {count, prefix, challenge?, under_attest_key?}: signing keys at the attest key's
 *    level, each attested by the attest key (or, with under_attest_key=false, by the platform
 *    key: an ordinary key, used only to play the attacker);
 *  - sign {alias, data}: ECDSA P-256 / SHA-256 over data, DER signature;
 *  - delete {aliases}, wipe, quit.
 *
 * Binary values travel as standard Base64. Keys require no user authentication, so that the
 * test runs unattended; they are still generated and used inside the secure hardware.
 */
final class WscdServer {
    static final String TAG = "WSCD";
    private static final String AK = "ak";

    private final Context ctx;
    private final int port;
    private final KeyStore ks;
    private final SecureRandom random = new SecureRandom();
    private boolean running = true;

    WscdServer(Context ctx, int port) throws Exception {
        this.ctx = ctx;
        this.port = port;
        ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
    }

    String serve() throws IOException {
        int served = 0;
        try (ServerSocket server = new ServerSocket()) {
            server.setReuseAddress(true);
            server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port));
            Log.i(TAG, ctx.getPackageName() + " listening on 127.0.0.1:" + port);
            while (running) {
                try (Socket socket = server.accept()) {
                    socket.setTcpNoDelay(true);
                    BufferedReader in = new BufferedReader(
                            new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                    Writer out = new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8);
                    String line;
                    while (running && (line = in.readLine()) != null) {
                        out.write(handle(line).toString());
                        out.write('\n');
                        out.flush();
                        served++;
                    }
                } catch (IOException e) {
                    Log.w(TAG, "connection closed: " + e);
                }
            }
        }
        return "WSCD " + ctx.getPackageName() + " stopped after " + served + " requests";
    }

    private JSONObject handle(String line) {
        JSONObject reply = new JSONObject();
        try {
            JSONObject req = new JSONObject(line);
            String op = req.optString("op");
            long t = System.nanoTime();
            switch (op) {
                case "info": info(reply); break;
                case "activate": activate(req, reply); break;
                case "generate": generate(req, reply); break;
                case "sign": sign(req, reply); break;
                case "delete": delete(req, reply); break;
                case "wipe": wipe(reply); break;
                case "quit": running = false; break;
                default: throw new IllegalArgumentException("unknown op '" + op + "'");
            }
            reply.put("ok", true);
            reply.put("ms", (System.nanoTime() - t) / 1e6);
        } catch (Exception e) {
            Log.w(TAG, "request failed: " + describe(e));
            reply = new JSONObject();
            try {
                reply.put("ok", false);
                reply.put("error", describe(e));
            } catch (Exception ignored) {
                // a JSONObject accepts any string
            }
        }
        return reply;
    }

    private void info(JSONObject reply) throws Exception {
        PackageManager pm = ctx.getPackageManager();
        reply.put("package", ctx.getPackageName());
        reply.put("manufacturer", Build.MANUFACTURER);
        reply.put("model", Build.MODEL);
        reply.put("release", Build.VERSION.RELEASE);
        reply.put("sdk", Build.VERSION.SDK_INT);
        reply.put("security_patch", Build.VERSION.SECURITY_PATCH);
        reply.put("strongbox", pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE));
        reply.put("app_attest_keys", pm.hasSystemFeature(PackageManager.FEATURE_KEYSTORE_APP_ATTEST_KEY));
        reply.put("activated_level", ks.containsAlias(AK) ? akLevel() : JSONObject.NULL);
        JSONArray aliases = new JSONArray();
        for (String a : Collections.list(ks.aliases())) aliases.put(a);
        reply.put("aliases", aliases);
    }

    /**
     * Activation: a fresh attest key, attested by the platform key over the Wallet Provider's
     * challenge. Earlier keys of this app are deleted first: a new attest key is a new Wallet
     * Unit, and keys attested by the old one no longer belong to it.
     */
    private void activate(JSONObject req, JSONObject reply) throws Exception {
        String level = req.optString("level", "strongbox").toLowerCase();
        byte[] challenge = decode(req.getString("challenge"));
        wipe(new JSONObject());
        long t = System.nanoTime();
        generate(AK, KeyProperties.PURPOSE_ATTEST_KEY, "strongbox".equals(level), challenge, null);
        double genMs = (System.nanoTime() - t) / 1e6;
        String actual = securityLevel(AK, "strongbox".equals(level) ? "STRONGBOX" : "TEE");
        writeLevel(actual);
        reply.put("alias", AK);
        reply.put("level", actual);
        reply.put("gen_ms", genMs);
        reply.put("chain", chain(AK));
    }

    /** Device keys at the attest key's security level, each attested by the attest key. */
    private void generate(JSONObject req, JSONObject reply) throws Exception {
        if (!ks.containsAlias(AK)) throw new IllegalStateException("not activated: there is no attest key");
        int count = req.optInt("count", 1);
        String prefix = req.optString("prefix", "dk");
        boolean underAk = req.optBoolean("under_attest_key", true);
        byte[] challenge = req.has("challenge") ? decode(req.getString("challenge")) : null;
        boolean strongbox = "STRONGBOX".equals(akLevel());
        JSONArray keys = new JSONArray();
        long stamp = System.currentTimeMillis();
        for (int i = 0; i < count; i++) {
            String alias = prefix + "-" + stamp + "-" + i;
            long t = System.nanoTime();
            generate(alias, KeyProperties.PURPOSE_SIGN, strongbox, challenge != null ? challenge : fresh(),
                    underAk ? AK : null);
            JSONObject k = new JSONObject();
            k.put("alias", alias);
            k.put("gen_ms", (System.nanoTime() - t) / 1e6);
            k.put("chain", chain(alias));
            keys.put(k);
        }
        reply.put("keys", keys);
    }

    private void sign(JSONObject req, JSONObject reply) throws Exception {
        String alias = req.getString("alias");
        PrivateKey key = (PrivateKey) ks.getKey(alias, null);
        if (key == null) throw new IllegalArgumentException("no key with alias '" + alias + "'");
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(key);
        s.update(decode(req.getString("data")));
        reply.put("signature", encode(s.sign()));
    }

    private void delete(JSONObject req, JSONObject reply) throws Exception {
        JSONArray aliases = req.getJSONArray("aliases");
        int deleted = 0;
        for (int i = 0; i < aliases.length(); i++) {
            String a = aliases.getString(i);
            if (ks.containsAlias(a)) {
                ks.deleteEntry(a);
                deleted++;
            }
        }
        reply.put("deleted", deleted);
    }

    private void wipe(JSONObject reply) throws Exception {
        int deleted = 0;
        for (String a : Collections.list(ks.aliases())) {
            ks.deleteEntry(a);
            deleted++;
        }
        reply.put("deleted", deleted);
    }

    private void generate(String alias, int purposes, boolean strongbox, byte[] challenge,
                          String attestKeyAlias) throws Exception {
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(alias, purposes)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setIsStrongBoxBacked(strongbox)
                .setAttestationChallenge(challenge);
        if ((purposes & KeyProperties.PURPOSE_SIGN) != 0) b.setDigests(KeyProperties.DIGEST_SHA256);
        if (attestKeyAlias != null) b.setAttestKeyAlias(attestKeyAlias);
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        g.initialize(b.build());
        g.generateKeyPair();
    }

    /** Where the keystore put the key; [fallback] if KeyInfo is not available for it. */
    private String securityLevel(String alias, String fallback) {
        try {
            PrivateKey key = (PrivateKey) ks.getKey(alias, null);
            KeyInfo info = KeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore")
                    .getKeySpec(key, KeyInfo.class);
            switch (info.getSecurityLevel()) {
                case KeyProperties.SECURITY_LEVEL_STRONGBOX: return "STRONGBOX";
                case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "TEE";
                case KeyProperties.SECURITY_LEVEL_SOFTWARE: return "SOFTWARE";
                default: return fallback;
            }
        } catch (Exception e) {
            return fallback;
        }
    }

    private String akLevel() throws IOException {
        File f = new File(ctx.getFilesDir(), "ak-level");
        if (!f.exists()) return "STRONGBOX";
        byte[] b = new byte[(int) f.length()];
        try (FileInputStream in = new FileInputStream(f)) {
            int n = in.read(b);
            return new String(b, 0, Math.max(n, 0), StandardCharsets.UTF_8).trim();
        }
    }

    private void writeLevel(String level) throws IOException {
        try (FileOutputStream out = new FileOutputStream(new File(ctx.getFilesDir(), "ak-level"))) {
            out.write(level.getBytes(StandardCharsets.UTF_8));
        }
    }

    private JSONArray chain(String alias) throws Exception {
        JSONArray a = new JSONArray();
        Certificate[] certs = ks.getCertificateChain(alias);
        if (certs != null) {
            for (Certificate c : certs) a.put(encode(c.getEncoded()));
        }
        return a;
    }

    private byte[] fresh() {
        byte[] c = new byte[16];
        random.nextBytes(c);
        return c;
    }

    private static byte[] decode(String s) {
        return Base64.decode(s, Base64.DEFAULT);
    }

    private static String encode(byte[] b) {
        return Base64.encodeToString(b, Base64.NO_WRAP);
    }

    private static String describe(Throwable e) {
        StringBuilder s = new StringBuilder(e.getClass().getSimpleName() + ": " + e.getMessage());
        for (Throwable c = e.getCause(); c != null; c = c.getCause()) {
            s.append(" <- ").append(c.getClass().getSimpleName()).append(": ").append(c.getMessage());
        }
        return s.toString();
    }
}
