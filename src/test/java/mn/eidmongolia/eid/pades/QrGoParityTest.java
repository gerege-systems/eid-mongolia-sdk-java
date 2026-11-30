package mn.eidmongolia.eid.pades;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import mn.eidmongolia.eid.internal.Cert;
import mn.eidmongolia.eid.internal.Der;
import mn.eidmongolia.eid.internal.Text;
import org.junit.Test;

/**
 * «My QR» verification rule by rule against the Go reference {@code verifyQR} (eid-mongolia-sdk-go qr.go): the same
 * accept / reject decision and error code for inputs the CA vector file does not cover — JSON (duplicate members, BOM,
 * depth, unpaired surrogate escapes, integers), canonical base64url, the chain (path building with backtracking, CA
 * validity without clock skew, x5c[1] key, qcStatements parsing), int64 time arithmetic, aud case folding and the trust
 * configuration. A generated TEST ONLY PKI signs every presentation.
 */
public class QrGoParityTest {
    static final Instant NOW = Instant.parse("2026-12-01T00:00:00Z");
    static final long IAT = NOW.getEpochSecond();
    static final String RP = "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    static final String SID = "0c1d2e3f-4a5b-4c6d-8e9f-a0b1c2d3e4f5";
    static final String NONCE = "order-1042-test-nonce";
    static final String ETSI = "PNOMN-000000000001";
    static final String RP_NAME = "TEST ONLY Bank";
    static final String DATA = "{\"source\":\"citizenid\",\"fields\":{\"reg_no\":\"УБ90010112\",\"given_name\":\"Бат\"}}";
    static final String QC_COMPLIANCE = "0.4.0.1862.1.1";

    // ── TEST ONLY PKI ──

    static long serial = 100;
    static final KeyPair ROOT_KEY = rsa(2048);
    static final KeyPair CA_KEY = rsa(2048);
    static final KeyPair LEAF_KEY = rsa(2048);
    static final KeyPair OTHER_KEY = rsa(2048);
    static final byte[] ROOT_NAME = name("TEST ONLY QR Root");
    static final byte[] CA_NAME = name("TEST ONLY QR Issuing CA");
    static final byte[] OTHER_NAME = name("TEST ONLY QR Other Root");
    static final byte[] ROOT = ca(ROOT_NAME, ROOT_NAME, ROOT_KEY.getPublic(), ROOT_KEY, 1, NOW.minusSeconds(86400 * 30), NOW.plusSeconds(86400 * 3650));
    static final byte[] CA = ca(ROOT_NAME, CA_NAME, CA_KEY.getPublic(), ROOT_KEY, 2, NOW.minusSeconds(86400 * 30), NOW.plusSeconds(86400 * 3650));
    static final byte[] LEAF = leaf(CA_KEY, ski(CA_KEY.getPublic()), qc(Der.seq(Der.oid(QC_COMPLIANCE))), NOW.minusSeconds(86400), NOW.plusSeconds(86400 * 365));

    static KeyPair rsa(int bits) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(bits);
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] name(String cn) {
        return Der.seq(Der.set(Der.seq(Der.oid("2.5.4.3"), Der.tlv(Der.UTF8_STRING, cn.getBytes(StandardCharsets.UTF_8)))));
    }

    static byte[] leafName() {
        return Der.seq(
            Der.set(Der.seq(Der.oid("2.5.4.6"), Der.tlv(Der.PRINTABLE_STRING, "MN".getBytes(StandardCharsets.US_ASCII)))),
            Der.set(Der.seq(Der.oid("2.5.4.4"), Der.tlv(Der.UTF8_STRING, "DORJ".getBytes(StandardCharsets.UTF_8)))),
            Der.set(Der.seq(Der.oid("2.5.4.42"), Der.tlv(Der.UTF8_STRING, "BAT".getBytes(StandardCharsets.UTF_8)))),
            Der.set(Der.seq(Der.oid("2.5.4.3"), Der.tlv(Der.UTF8_STRING, "DORJ BAT".getBytes(StandardCharsets.UTF_8)))),
            Der.set(Der.seq(Der.oid("2.5.4.5"), Der.tlv(Der.PRINTABLE_STRING, ETSI.getBytes(StandardCharsets.US_ASCII)))));
    }

    static byte[] ext(String oid, boolean critical, byte[] value) {
        return critical ? Der.seq(Der.oid(oid), Der.bool(true), Der.octets(value)) : Der.seq(Der.oid(oid), Der.octets(value));
    }

    /** RFC 5280 method 1: SHA-1 of the subjectPublicKey BIT STRING contents. */
    static byte[] ski(PublicKey k) {
        try {
            Der.Tlv bits = Der.parse(k.getEncoded()).child(1);
            byte[] v = bits.value();
            return MessageDigest.getInstance("SHA-1").digest(java.util.Arrays.copyOfRange(v, 1, v.length));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] utc(Instant t) {
        String s = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(t);
        return Der.tlv(Der.UTC_TIME, s.getBytes(StandardCharsets.US_ASCII));
    }

    static byte[] cert(byte[] issuer, byte[] subject, PublicKey pub, PrivateKey signer, long serial, Instant nb, Instant na, byte[]... exts) {
        byte[] alg = Der.seq(Der.oid("1.2.840.113549.1.1.11"), Der.nullValue());
        byte[] tbs = Der.seq(Der.tlv(Der.ctx(0), Der.integer(2)), Der.integer(BigInteger.valueOf(serial)), alg, issuer,
            Der.seq(utc(nb), utc(na)), subject, pub.getEncoded(), Der.tlv(Der.ctx(3), Der.seq(exts)));
        try {
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initSign(signer);
            s.update(tbs);
            byte[] sig = s.sign();
            byte[] bits = new byte[sig.length + 1];
            System.arraycopy(sig, 0, bits, 1, sig.length);
            return Der.seq(tbs, alg, Der.tlv(Der.BIT_STRING, bits));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** A CA: basicConstraints CA:TRUE, keyUsage keyCertSign + cRLSign, SKI, AKI = the signer's key id. */
    static byte[] ca(byte[] issuer, byte[] subject, PublicKey pub, KeyPair signer, long serial, Instant nb, Instant na) {
        return caWith(issuer, subject, pub, signer, serial, nb, na, Der.seq(Der.bool(true)));
    }

    /** {@link #ca} with the given basicConstraints value and extra extensions. */
    static byte[] caWith(byte[] issuer, byte[] subject, PublicKey pub, KeyPair signer, long serial, Instant nb, Instant na, byte[] bc, byte[]... extra) {
        List<byte[]> exts = new ArrayList<>(List.of(
            ext("2.5.29.19", true, bc),
            ext("2.5.29.15", true, Der.tlv(Der.BIT_STRING, new byte[] {1, 0x06})),
            ext("2.5.29.14", false, Der.octets(ski(pub))),
            ext("2.5.29.35", false, Der.seq(Der.tlv(0x80, ski(signer.getPublic()))))));
        exts.addAll(List.of(extra));
        return cert(issuer, subject, pub, signer.getPrivate(), serial, nb, na, exts.toArray(new byte[0][]));
    }

    static byte[] qc(byte[]... statements) {
        return Der.seq(statements);
    }

    /** P-CITIZEN-SIGN-like leaf: CA:FALSE, keyUsage digitalSignature + contentCommitment, AKI, qcStatements [qcValue]. */
    static byte[] leaf(KeyPair signer, byte[] aki, byte[] qcValue, Instant nb, Instant na, byte[]... extra) {
        List<byte[]> exts = new ArrayList<>(List.of(
            ext("2.5.29.19", true, Der.seq()),
            ext("2.5.29.15", true, Der.tlv(Der.BIT_STRING, new byte[] {6, (byte) 0xC0})),
            ext("2.5.29.35", false, Der.seq(Der.tlv(0x80, aki))),
            ext("1.3.6.1.5.5.7.1.3", false, qcValue)));
        exts.addAll(List.of(extra));
        return cert(CA_NAME, leafName(), LEAF_KEY.getPublic(), signer.getPrivate(), serial++, nb, na, exts.toArray(new byte[0][]));
    }

    static X509Certificate x509(byte[] der) {
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ── JWS ──

    static String b64u(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    static String b64u(String s) {
        return b64u(s.getBytes(StandardCharsets.UTF_8));
    }

    static String header(byte[] leaf, byte[] inter) {
        Base64.Encoder e = Base64.getEncoder();
        return "{\"alg\":\"PS256\",\"typ\":\"eidmn-myqr+jwt\",\"x5c\":[\"" + e.encodeToString(leaf) + "\",\"" + e.encodeToString(inter) + "\"]}";
    }

    static String payload(String iat, String exp, String extra) {
        return "{\"iss\":\"https://ca.eidmongolia.mn\",\"sub\":\"" + ETSI + "\",\"aud\":\"" + RP + "\",\"rp_name\":\"" + RP_NAME + "\",\"sid\":\""
            + SID + "\",\"nonce\":\"" + NONCE + "\",\"iat\":" + iat + ",\"exp\":" + exp + ",\"statement\":\"" + EidQr.statement(RP_NAME)
            + "\",\"data\":" + DATA + extra + "}";
    }

    static String payload() {
        return payload(Long.toString(IAT), Long.toString(IAT + 300), "");
    }

    /** JSON escape {@code \\u<hex>} (built here, not written in the source). */
    static String u(String hex) {
        return String.valueOf((char) 92) + "u" + hex;
    }

    static String signSegments(String h64, String p64) {
        try {
            Signature s = Signature.getInstance("RSASSA-PSS");
            s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            s.initSign(LEAF_KEY.getPrivate());
            s.update((h64 + "." + p64).getBytes(StandardCharsets.US_ASCII));
            return h64 + "." + p64 + "." + b64u(s.sign());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String jws(String headerJson, String payloadJson) {
        return signSegments(b64u(headerJson), b64u(payloadJson));
    }

    static String jws(String payloadJson) {
        return jws(header(LEAF, CA), payloadJson);
    }

    static EidQr.Trust trust() {
        return trust(List.of(), List.of(Text.hex(ski(CA_KEY.getPublic()))));
    }

    static EidQr.Trust trust(List<byte[]> intermediates, List<String> skis) {
        List<X509Certificate> inter = new ArrayList<>();
        for (byte[] d : intermediates) inter.add(x509(d));
        return new EidQr.Trust(List.of(x509(ROOT)), inter, skis, (leaf, iss) -> "good", false);
    }

    static EidQr.Expect expect() {
        return new EidQr.Expect(RP, SID, NONCE, null, NOW.plusSeconds(10));
    }

    static String code(String jws, EidQr.Trust t) {
        try {
            EidQr.verify(jws, expect(), t);
            return "OK";
        } catch (EidQrException e) {
            return e.code();
        }
    }

    static String code(String jws) {
        return code(jws, trust());
    }

    static String claimsCode(String payloadJson) {
        try {
            List<QrJson.Member> m = QrJson.object(payloadJson);
            if (m == null) return EidQrException.JWS_MALFORMED;
            EidQr.checkClaims(m, expect(), ETSI, expect().now());
            return "OK";
        } catch (EidQrException e) {
            return e.code();
        }
    }

    /** The same base64url with the unused low bits of the last character set (Go Strict rejects it; the JDK ignores them). */
    static String nonCanonical(String s) {
        assertTrue("needs unused bits", s.length() % 4 == 2 || s.length() % 4 == 3);
        String abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        int i = abc.indexOf(s.charAt(s.length() - 1));
        assertEquals("canonical input", 0, i & 1);
        return s.substring(0, s.length() - 1) + abc.charAt(i | 1);
    }

    /** [json] padded with trailing spaces (JSON white space) until its UTF-8 length is not a multiple of 3. */
    static String unaligned(String json) {
        while (json.getBytes(StandardCharsets.UTF_8).length % 3 == 0) json += " ";
        return json;
    }

    // ── tests ──

    @Test
    public void baselineVerifies() {
        EidQr.Result r = EidQr.verify(jws(payload()), expect(), trust());
        assertEquals("citizenid", r.source());
        assertEquals("reg_no", r.data().get(0).getKey());
        assertEquals(ETSI, r.signer().etsi());
    }

    @Test
    public void duplicateMembersAreRejectedAtTheLevelsGoChecks() {
        // Top-level claim twice (first value wrong, last right): Go jsonObject → QR_JWS_MALFORMED.
        String dup = payload().replaceFirst("\\{", "{\"iss\":\"https://ca.example.test\",");
        assertEquals(EidQrException.JWS_MALFORMED, code(jws(dup)));
        // The same name written with an escape is a duplicate after unescaping.
        String esc = "{\"" + u("0069") + "ss\":\"https://ca.eidmongolia.mn\"," + payload().substring(1);
        assertEquals(EidQrException.JWS_MALFORMED, code(jws(esc)));
        // Header member twice.
        String h = header(LEAF, CA).replaceFirst("\\{", "{\"typ\":\"eidmn-myqr+jwt\",");
        assertEquals(EidQrException.HEADER_INVALID, code(jws(h, payload())));
        // data / fields members twice → QR_DATA_INVALID.
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"source\":\"citizenid\"", "\"source\":\"dan\",\"source\":\"citizenid\""))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"given_name\":\"Бат\"", "\"given_name\":\"Бат\",\"given_name\":\"Дорж\""))));
        // Inside the value of an unknown claim Go does not look for duplicates: accepted.
        assertEquals("OK", code(jws(payload(Long.toString(IAT), Long.toString(IAT + 300), ",\"ext\":{\"a\":1,\"a\":[{\"b\":2,\"b\":3}]}"))));
    }

    @Test
    public void byteOrderMarkIsNotWhiteSpace() {
        String bom = String.valueOf((char) 0xFEFF);
        assertEquals(EidQrException.JWS_MALFORMED, code(jws(bom + payload())));
        assertEquals(EidQrException.HEADER_INVALID, code(jws(bom + header(LEAF, CA), payload())));
        // JSON white space around the object is fine (Go decoder).
        assertEquals("OK", code(jws(" \r\n\t" + header(LEAF, CA) + "\n", "\n " + payload() + " \t")));
    }

    @Test
    public void base64urlMustBeCanonical() {
        String[] seg = jws(unaligned(header(LEAF, CA)), unaligned(payload())).split("\\.");
        assertEquals("OK", code(seg[0] + "." + seg[1] + "." + seg[2]));
        // Signature: same bytes for the JDK decoder, Go RawURLEncoding.Strict() rejects it.
        assertTrue(seg[2].length() % 4 != 0);
        assertEquals(EidQrException.SIGNATURE_INVALID, code(seg[0] + "." + seg[1] + "." + nonCanonical(seg[2])));
        // Header / payload: signed as sent (the signature covers the text), still rejected.
        assertEquals(EidQrException.HEADER_INVALID, code(signSegments(nonCanonical(seg[0]), seg[1])));
        assertEquals(EidQrException.JWS_MALFORMED, code(signSegments(seg[0], nonCanonical(seg[1]))));
        assertNull(EidQr.b64UrlOrNull("QR"));
        assertNotNull(EidQr.b64UrlOrNull("QQ"));
    }

    @Test
    public void invalidUtf8IsRejected() {
        byte[] p = payload(Long.toString(IAT), Long.toString(IAT + 300), ",\"ext\":\"#\"").getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < p.length; i++) if (p[i] == '#') p[i] = (byte) 0xC0; // lone lead byte inside an unknown claim
        assertEquals(EidQrException.JWS_MALFORMED, code(signSegments(b64u(header(LEAF, CA)), b64u(p))));
    }

    /** The payload with [extra] members appended. */
    static String payloadWith(String extra) {
        return payload(Long.toString(IAT), Long.toString(IAT + 300), extra);
    }

    @Test
    public void unpairedSurrogateEscapesAreRejectedEverywhere() {
        String lone = u("d800");
        String low = u("dc00");
        // Where the string is read, the rule of that place decides the code (as 0.3.0): fields value / key, data member
        // name, source → QR_DATA_INVALID; a claim → QR_CLAIMS_INVALID; header → QR_HEADER_INVALID.
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"Бат\"", "\"" + lone + "x\""))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"reg_no\"", "\"" + low + "\""))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"source\":", "\"" + low + "\":1,\"source\":"))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"citizenid\"", "\"" + low + "\""))));
        assertEquals(EidQrException.CLAIMS_INVALID, code(jws(payload().replace("\"iss\":\"https://ca.eidmongolia.mn\"", "\"iss\":\"" + low + "\""))));
        assertEquals(EidQrException.HEADER_INVALID, code(jws(header(LEAF, CA).replace("eidmn-myqr+jwt", lone), payload())));
        // A string that is never read (an unknown claim's name or value, at any depth) → QR_JWS_MALFORMED, after the claims.
        assertEquals(EidQrException.JWS_MALFORMED, code(jws("{\"" + low + "\":1," + payload().substring(1))));
        assertEquals(EidQrException.JWS_MALFORMED, code(jws(payloadWith(",\"ext\":[{\"a\":\"" + lone + "\"}]"))));
        assertEquals(EidQrException.JWS_MALFORMED, code(jws(payloadWith(",\"ext\":\"" + lone + u("0041") + "\""))));
        assertEquals(EidQrException.JWS_MALFORMED, code(jws(payloadWith(",\"ext\":\"" + u("de00") + u("d83d") + "\""))));
        // A valid pair, an escaped backslash before "u", a literal U+FFFD in a value: accepted.
        EidQr.Result r = EidQr.verify(jws(payloadWith(",\"ext\":\"" + (char) 92 + (char) 92 + "ud800\"")
            .replace("\"Бат\"", "\"" + u("d83d") + u("de00") + "\uFFFD\"")), expect(), trust());
        assertEquals(new String(Character.toChars(0x1F600)) + "\uFFFD", r.data().get(1).getValue());
        assertNull(QrJson.string("\"" + lone + u("0041") + "\""));
        assertTrue(QrJson.loneSurrogate("{\"a\":\"" + low + "\"}"));
        assertFalse(QrJson.loneSurrogate("{\"a\":\"" + u("d83d") + u("de00") + "\"}"));
    }

    @Test
    public void fieldKeysFollowTheCaKeyCheck() {
        // CA checkMyQRKey: 1–64 code points, no C0 / C1 control, no U+FFFD (literal or escaped).
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"reg_no\"", "\"" + u("fffd") + "\""))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"reg_no\"", "\"a\uFFFDb\""))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"reg_no\"", "\"a\u0085\""))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"reg_no\"", "\"a" + u("001f") + "\""))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"reg_no\"", "\"\""))));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"reg_no\"", "\"" + "к".repeat(65) + "\""))));
        assertEquals("OK", code(jws(payload().replace("\"reg_no\"", "\"" + "к".repeat(63) + new String(Character.toChars(0x1F600)) + "\""))));
    }

    @Test
    public void nestingDepthIs64() {
        // 64 nested arrays / objects, the outer object included.
        int inner = QrJson.MAX_DEPTH - 1;
        assertNotNull(QrJson.object("{\"a\":" + "[".repeat(inner) + "]".repeat(inner) + "}"));
        assertNull(QrJson.object("{\"a\":" + "[".repeat(inner + 1) + "]".repeat(inner + 1) + "}"));
        assertNotNull(QrJson.object("{\"a\":" + "{\"b\":".repeat(inner - 1) + "[1]" + "}".repeat(inner - 1) + "}"));
        // Far beyond the limit: rejected without exhausting the stack (iterative validator).
        assertNull(QrJson.object("{\"a\":" + "[".repeat(400_000) + "}"));
        String depth = "[".repeat(inner) + "]".repeat(inner);
        assertEquals("OK", code(jws(payloadWith(",\"ext\":" + depth))));
        assertEquals(EidQrException.JWS_MALFORMED, code(jws(payloadWith(",\"ext\":[" + depth + "]"))));
        assertEquals(EidQrException.HEADER_INVALID, code(jws(header(LEAF, CA).replace("\"PS256\"", "[" + depth + "]"), payload())));
    }

    @Test
    public void acceptedClaimsJsonParsesWithAStandardReader() {
        // claimsJson of every accepted edge case must be consumable by an ordinary strict JSON reader (here the SDK's general
        // RFC 8259 reader: depth 64, no surrogate tolerance needed because none can be accepted).
        String[] accepted = {
            payload(),
            payloadWith(",\"ext\":{\"a\":1,\"a\":[{\"b\":2,\"b\":3}]}"),
            payloadWith(",\"ext\":" + "[".repeat(QrJson.MAX_DEPTH - 1) + "]".repeat(QrJson.MAX_DEPTH - 1)),
            payload().replace("\"Бат\"", "\"" + u("d83d") + u("de00") + "\uFFFD" + u("0000").replace("0000", "0041") + "\""),
            "\n " + payload() + " \t",
        };
        for (String p : accepted) {
            EidQr.Result r = EidQr.verify(jws(p), expect(), trust());
            Object v = Json.parse(r.claimsJson().getBytes(StandardCharsets.UTF_8));
            assertTrue(p, v instanceof Json.Obj);
            for (Map.Entry<String, String> kv : r.data()) assertTrue(mn.eidmongolia.eid.internal.Text.validSurrogates(kv.getKey() + kv.getValue()));
        }
    }

    @Test
    public void trailingNewlinesAreNotAccepted() {
        // The regexes are whole-string (Matcher.matches), so a "$" before a final newline cannot pass.
        assertEquals(EidQrException.JWS_MALFORMED, code(jws(payload()) + "\n"));
        assertEquals(EidQrException.DATA_INVALID, code(jws(payload().replace("\"citizenid\"", "\"dan\\n\""))));
        try {
            EidQr.parse("EIDMN-QR1:" + "A".repeat(42) + "\nA");
            fail("token with an inner newline");
        } catch (EidQrException e) {
            assertEquals(EidQrException.FORMAT_INVALID, e.code());
        }
    }

    @Test
    public void jsonGrammarIsStrict() {
        assertNull(QrJson.object("{\"a\":1,}"));
        assertNull(QrJson.object("{\"a\":01}"));
        assertNull(QrJson.object("{\"a\":1}{}"));
        assertNull(QrJson.object("{\"a\":1} x"));
        assertNull(QrJson.object("{\"a\":tru}"));
        assertNull(QrJson.object("{\"a\":\"\u0001\"}"));
        assertNull(QrJson.object("{\"a\":\"" + (char) 92 + "x\"}"));
        assertNull(QrJson.object("{\"a\":[1 2]}"));
        assertNull(QrJson.object("{\"a\" 1}"));
        assertNull(QrJson.object("[]"));
        assertNull(QrJson.object(""));
        assertNotNull(QrJson.object("{}"));
        assertNotNull(QrJson.object("{\"a\":[-0.5e+3,true,false,null,{\"b\":\"" + u("00e9") + "\"}]}"));
        assertEquals(List.of("\"x\"", "[1,{\"y\":2}]"), QrJson.array("[\"x\" , [1,{\"y\":2}] ]"));
    }

    @Test
    public void integersAreGoParseInt() {
        assertEquals(Long.valueOf(0), QrJson.integer("-0"));
        assertEquals(Long.valueOf(Long.MIN_VALUE), QrJson.integer("-9223372036854775808"));
        assertEquals(Long.valueOf(Long.MAX_VALUE), QrJson.integer("9223372036854775807"));
        assertNull(QrJson.integer("9223372036854775808"));
        assertNull(QrJson.integer("1.0"));
        assertNull(QrJson.integer("1e3"));
        assertNull(QrJson.integer("\"1\""));
        assertEquals(EidQrException.CLAIMS_INVALID, claimsCode(payload(IAT + ".0", Long.toString(IAT + 300), "")));
        assertEquals(EidQrException.CLAIMS_INVALID, claimsCode(payload(Long.toString(IAT), "null", "")));
    }

    @Test
    public void timeArithmeticIsGos() {
        // exp − iat wraps to 1 (int64); Go: time.Unix(iat) wraps into the past (not «future»), exp is far past → EXPIRED.
        assertEquals(EidQrException.EXPIRED, claimsCode(payload(Long.toString(Long.MAX_VALUE), Long.toString(Long.MIN_VALUE), "")));
        // iat near MaxInt64: iat + 62135596800 wraps negative → EXPIRED, not NOT_YET_VALID.
        assertEquals(EidQrException.EXPIRED, claimsCode(payload(Long.toString(Long.MAX_VALUE - 300), Long.toString(Long.MAX_VALUE), "")));
        // Just below the wrap: a plain future iat.
        long edge = Long.MAX_VALUE - 62135596800L - 300;
        assertEquals(EidQrException.NOT_YET_VALID, claimsCode(payload(Long.toString(edge), Long.toString(edge + 300), "")));
        // Far past, no wrap: EXPIRED.
        assertEquals(EidQrException.EXPIRED, claimsCode(payload(Long.toString(Long.MIN_VALUE + 1), Long.toString(Long.MIN_VALUE + 301), "")));
        // Edges in whole seconds: iat = now + 60 ok, + 61 future; now = exp + 59 ok, exp + 60 expired.
        assertEquals("OK", claimsCode(payload(Long.toString(IAT + 10 + 60), Long.toString(IAT + 10 + 60 + 300), "")));
        assertEquals(EidQrException.NOT_YET_VALID, claimsCode(payload(Long.toString(IAT + 10 + 61), Long.toString(IAT + 10 + 61 + 300), "")));
        assertEquals("OK", claimsCode(payload(Long.toString(IAT + 10 - 359), Long.toString(IAT + 10 - 59), "")));
        assertEquals(EidQrException.EXPIRED, claimsCode(payload(Long.toString(IAT + 10 - 360), Long.toString(IAT + 10 - 60), "")));
    }

    @Test
    public void audienceIsGoEqualFold() {
        assertTrue(EidQr.equalFold(RP.toUpperCase(java.util.Locale.ROOT), RP));
        assertTrue(EidQr.equalFold("\u212A", "k")); // KELVIN SIGN
        assertTrue(EidQr.equalFold("\u017F", "S")); // LATIN SMALL LETTER LONG S
        assertTrue(EidQr.equalFold("\u03C2", "\u03A3")); // final sigma
        assertFalse(EidQr.equalFold("\u0130", "i"));
        assertFalse(EidQr.equalFold("\u0131", "I"));
        assertFalse(EidQr.equalFold("ab", "abc"));
        assertFalse(EidQr.equalFold("\u00DF", "ss"));
        String p = payload().replace("\"aud\":\"" + RP + "\"", "\"aud\":\"rp-\u017Fet\"");
        List<QrJson.Member> m = QrJson.object(p);
        EidQr.checkClaims(m, new EidQr.Expect("RP-SET", SID, NONCE, null, NOW.plusSeconds(10)), ETSI, NOW.plusSeconds(10));
        try {
            EidQr.checkClaims(m, new EidQr.Expect("rp-\u0130et", SID, NONCE, null, NOW.plusSeconds(10)), ETSI, NOW.plusSeconds(10));
            fail("dotted capital I folded");
        } catch (EidQrException e) {
            assertEquals(EidQrException.AUDIENCE_MISMATCH, e.code());
        }
    }

    @Test
    public void chainBuildingBacktracks() {
        // x5c[1] = a decoy with the issuing CA's name and key, but issued by an untrusted root: a path through it is a dead
        // end; Go Verify also tries the trusted copy of the CA from the intermediates and succeeds.
        byte[] decoy = ca(OTHER_NAME, CA_NAME, CA_KEY.getPublic(), OTHER_KEY, 3, NOW.minusSeconds(86400), NOW.plusSeconds(86400 * 365));
        X509Certificate[] seen = new X509Certificate[1];
        EidQr.Trust base = trust(List.of(CA), List.of(Text.hex(ski(CA_KEY.getPublic()))));
        EidQr.Trust t = new EidQr.Trust(base.anchors(), base.intermediates(), base.allowedIssuerSkis(), (leaf, iss) -> {
            seen[0] = iss;
            return "good";
        }, false);
        assertEquals("OK", code(jws(header(LEAF, decoy), payload()), t));
        assertEquals("revocation gets the issuer of the valid chain", x509(CA), seen[0]);
        // Without the trusted copy only the dead end remains.
        assertEquals(EidQrException.CHAIN_INVALID, code(jws(header(LEAF, decoy), payload())));
    }

    @Test
    public void caValidityHasNoClockSkew() {
        // Issuing CA expired 5 s before now; the leaf is valid. Go checks CAs at the clamped chain time without skew.
        byte[] shortCa = ca(ROOT_NAME, CA_NAME, CA_KEY.getPublic(), ROOT_KEY, 4, NOW.minusSeconds(86400), NOW.plusSeconds(5));
        assertEquals(EidQrException.CHAIN_INVALID, code(jws(header(LEAF, shortCa), payload())));
        // The leaf itself gets ± 60 s: expired 30 s ago is accepted (chain checked at the leaf's notAfter).
        byte[] old = leaf(CA_KEY, ski(CA_KEY.getPublic()), qc(Der.seq(Der.oid(QC_COMPLIANCE))), NOW.minusSeconds(86400), NOW.minusSeconds(20));
        assertEquals("OK", code(jws(header(old, CA), payload())));
        byte[] older = leaf(CA_KEY, ski(CA_KEY.getPublic()), qc(Der.seq(Der.oid(QC_COMPLIANCE))), NOW.minusSeconds(86400), NOW.minusSeconds(51));
        assertEquals(EidQrException.CHAIN_INVALID, code(jws(header(older, CA), payload())));
    }

    /** The code and message of a verify call, "OK" on success. */
    static String message(String jws, EidQr.Trust t) {
        try {
            EidQr.verify(jws, expect(), t);
            return "OK";
        } catch (EidQrException e) {
            return e.code() + " " + e.getMessage();
        }
    }

    static void assertChain(String want, String jws, EidQr.Trust t) {
        String got = message(jws, t);
        assertTrue(got, got.startsWith(EidQrException.CHAIN_INVALID) && got.contains(want));
    }

    /**
     * The chain rules with SIGN-shaped leaves (KeyUsage contentCommitment, QcCompliance — so the path is actually built;
     * the AUTH leaves of the conformance corpus fail KeyUsage first): each fail-closed reason, and the positive control.
     */
    @Test
    public void failClosedChains() {
        Instant nb = NOW.minusSeconds(86400);
        Instant na = NOW.plusSeconds(86400 * 365);
        byte[] caBc = Der.seq(Der.bool(true));
        byte[] unknownCritical = ext("1.3.6.1.4.1.99999.1", true, Der.nullValue());
        // A CA with nameConstraints (even satisfied) or an unknown critical extension never takes part in a chain.
        byte[] nc = ext("2.5.29.30", false, Der.seq(Der.tlv(0xA0, Der.seq(Der.tlv(0x82, "example.test".getBytes(StandardCharsets.US_ASCII))))));
        assertChain("name constraints", jws(header(LEAF, caWith(ROOT_NAME, CA_NAME, CA_KEY.getPublic(), ROOT_KEY, 7, nb, na, caBc, nc)), payload()), trust());
        assertChain("unknown critical", jws(header(LEAF, caWith(ROOT_NAME, CA_NAME, CA_KEY.getPublic(), ROOT_KEY, 8, nb, na, caBc, unknownCritical)), payload()), trust());
        // A critical extension the X.509 parsers understand but the SDK does not handle (inhibitAnyPolicy, policyConstraints).
        byte[] inhibit = ext("2.5.29.54", true, Der.integer(0));
        assertChain("unknown critical", jws(header(LEAF, caWith(ROOT_NAME, CA_NAME, CA_KEY.getPublic(), ROOT_KEY, 12, nb, na, caBc, inhibit)), payload()), trust());
        byte[] policyConstraints = ext("2.5.29.36", true, Der.seq(Der.tlv(0x80, new byte[] {0})));
        assertChain("unknown critical", jws(header(LEAF, caWith(ROOT_NAME, CA_NAME, CA_KEY.getPublic(), ROOT_KEY, 13, nb, na, caBc, policyConstraints)), payload()), trust());
        // The leaf with an unknown critical extension.
        byte[] critLeaf = leaf(CA_KEY, ski(CA_KEY.getPublic()), qc(Der.seq(Der.oid(QC_COMPLIANCE))), nb, na, unknownCritical);
        assertChain("unknown critical", jws(header(critLeaf, CA), payload()), trust());
        // pathLenConstraint 0 on a CA with one intermediate CA below it; the same CA without the limit is fine.
        byte[] midName = name("TEST ONLY QR Mid");
        KeyPair midKey = rsa(2048);
        byte[] mid0 = caWith(ROOT_NAME, midName, midKey.getPublic(), ROOT_KEY, 9, nb, na, Der.seq(Der.bool(true), Der.integer(0)));
        byte[] mid = caWith(ROOT_NAME, midName, midKey.getPublic(), ROOT_KEY, 10, nb, na, caBc);
        byte[] underMid = ca(midName, CA_NAME, CA_KEY.getPublic(), midKey, 11, nb, na);
        List<String> skis = List.of(Text.hex(ski(CA_KEY.getPublic())));
        assertChain("pathLenConstraint", jws(header(LEAF, underMid), payload()), trust(List.of(mid0), skis));
        assertEquals("OK", code(jws(header(LEAF, underMid), payload()), trust(List.of(mid), skis)));
        // An intermediate that is not a CA.
        byte[] notCa = caWith(ROOT_NAME, CA_NAME, CA_KEY.getPublic(), ROOT_KEY, 14, nb, na, Der.seq());
        assertChain("CA", jws(header(LEAF, notCa), payload()), trust());
    }

    @Test
    public void issuerWithoutSkiIsAllowedByItsOwnKeyIdNeverTheLeafsAki() {
        // Issuing CA without SKI; the leaf claims a forged AKI. Allowlist by the CA's RFC 5280 method-1 id → OK; by the
        // leaf's AKI → QR_CHAIN_INVALID.
        Instant nb = NOW.minusSeconds(86400);
        Instant na = NOW.plusSeconds(86400 * 365);
        byte[] noSki = cert(ROOT_NAME, CA_NAME, CA_KEY.getPublic(), ROOT_KEY.getPrivate(), 15, nb, na,
            ext("2.5.29.19", true, Der.seq(Der.bool(true))),
            ext("2.5.29.15", true, Der.tlv(Der.BIT_STRING, new byte[] {1, 0x06})),
            ext("2.5.29.35", false, Der.seq(Der.tlv(0x80, ski(ROOT_KEY.getPublic())))));
        byte[] forged = new byte[20];
        java.util.Arrays.fill(forged, (byte) 0xAB);
        byte[] l = leaf(CA_KEY, forged, qc(Der.seq(Der.oid(QC_COMPLIANCE))), nb, na);
        assertEquals("OK", code(jws(header(l, noSki), payload()), trust(List.of(), List.of(Text.hex(ski(CA_KEY.getPublic()))))));
        assertEquals(EidQrException.CHAIN_INVALID, code(jws(header(l, noSki), payload()), trust(List.of(), List.of(Text.hex(forged)))));
    }

    @Test
    public void authorityKeyIdMismatchDoesNotExcludeTheIssuer() {
        // Go findPotentialParents only orders by AKI/SKI; the signature decides.
        byte[] l = leaf(CA_KEY, new byte[20], qc(Der.seq(Der.oid(QC_COMPLIANCE))), NOW.minusSeconds(86400), NOW.plusSeconds(86400));
        assertEquals("OK", code(jws(header(l, CA), payload())));
    }

    @Test
    public void weakX5c1IsRejectedEvenOffPath() {
        KeyPair weak = rsa(1024);
        byte[] w = ca(ROOT_NAME, name("TEST ONLY QR Weak"), weak.getPublic(), ROOT_KEY, 5, NOW.minusSeconds(86400), NOW.plusSeconds(86400));
        assertEquals(EidQrException.CHAIN_INVALID, code(jws(header(LEAF, w), payload()), trust(List.of(CA), List.of(Text.hex(ski(CA_KEY.getPublic()))))));
    }

    @Test
    public void qcStatementsAreParsedLikeGoEncodingAsn1() {
        byte[] compliance = Der.oid(QC_COMPLIANCE);
        byte[] aki = ski(CA_KEY.getPublic());
        Instant nb = NOW.minusSeconds(86400);
        Instant na = NOW.plusSeconds(86400);
        // Go checks only the tag number (16) of a statement, not its class: [CONTEXT 16] { QcCompliance } qualifies.
        byte[] ctx16 = leaf(CA_KEY, aki, qc(Der.tlv(0xB0, compliance)), nb, na);
        assertEquals("OK", code(jws(header(ctx16, CA), payload())));
        // Bytes after the statement's OID are ignored (QcType etc.).
        byte[] extra = leaf(CA_KEY, aki, qc(Der.seq(compliance, Der.seq(Der.oid("0.4.0.1862.1.6.1")))), nb, na);
        assertEquals("OK", code(jws(header(extra, CA), payload())));
        // Any malformed statement fails the level (Go: error): a sub-identifier ≥ 2^31, a non-SEQUENCE tag, no OID, a
        // non-minimal length, trailing bytes after the SEQUENCE; no QcCompliance → ADVANCED.
        byte[][] bad = {
            qc(Der.seq(compliance), Der.seq(Der.oid("1.2.4294967296"))),
            qc(Der.seq(compliance), Der.set(compliance)),
            qc(Der.seq(compliance), Der.seq(Der.integer(1))),
            Der.concat(new byte[] {0x30, (byte) 0x81, 0x0a}, Der.seq(compliance)),
            Der.concat(qc(Der.seq(compliance)), new byte[] {0}),
            qc(Der.seq(Der.oid("0.4.0.1862.1.4"))),
        };
        for (byte[] q : bad) {
            byte[] l = leaf(CA_KEY, aki, q, nb, na);
            assertFalse(Text.hex(q), EidQr.isQualified(Cert.parse(l)));
            assertEquals(Text.hex(q), EidQrException.CHAIN_INVALID, code(jws(header(l, CA), payload())));
        }
    }

    @Test
    public void trustConfigurationErrors() {
        KeyPair weak = rsa(1024);
        byte[] weakRoot = ca(name("TEST ONLY Weak Root"), name("TEST ONLY Weak Root"), weak.getPublic(), weak, 6, NOW.minusSeconds(86400), NOW.plusSeconds(86400));
        EidQr.Trust weakAnchor = new EidQr.Trust(List.of(x509(ROOT), x509(weakRoot)), List.of(), List.of(Text.hex(ski(CA_KEY.getPublic()))), (l, i) -> "good", false);
        try {
            EidQr.verify("x", expect(), weakAnchor);
            fail("weak anchor accepted");
        } catch (IllegalArgumentException expected) {
            // Go NewValidator: configuration error before the JWS is looked at.
        }
        EidQr.Trust badSki = new EidQr.Trust(List.of(x509(ROOT)), List.of(), List.of("not-hex"), (l, i) -> "good", false);
        try {
            EidQr.verify(jws(payload()), expect(), badSki);
            fail("non-hex SKI accepted");
        } catch (IllegalArgumentException expected) {
            // ok
        }
        // Go normalisation: trim, drop ':', lower case.
        String hex = Text.hex(ski(CA_KEY.getPublic())).toUpperCase(java.util.Locale.ROOT);
        StringBuilder colons = new StringBuilder(" ");
        for (int i = 0; i < hex.length(); i += 2) colons.append(i == 0 ? "" : ":").append(hex, i, i + 2);
        assertEquals("OK", code(jws(payload()), trust(List.of(), List.of(colons.append('\t').toString()))));
    }

    @Test
    public void issuerAllowlistUsesTheFoundIssuer() {
        EidQr.Trust other = trust(List.of(), List.of(Text.hex(ski(OTHER_KEY.getPublic()))));
        assertEquals(EidQrException.CHAIN_INVALID, code(jws(payload()), other));
        assertEquals(EidQrException.CHAIN_INVALID, code(jws(header(LEAF, CA), payload()), trust(List.of(), List.of("00"))));
    }
}
