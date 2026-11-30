package mn.eidmongolia.eid.pades;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import mn.eidmongolia.eid.EidException;
import mn.eidmongolia.eid.OcspRevocationChecker;
import mn.eidmongolia.eid.RevocationStatus;
import mn.eidmongolia.eid.internal.Cert;
import mn.eidmongolia.eid.internal.Text;

/**
 * «Миний QR» (contract {@code myqr-2026-10-26}): the citizen shows {@code EIDMN-QR1:<token>} in the eID app → the RP
 * starts the session with the raw RP-API ({@code POST /authentication/qr}) → the citizen approves with PIN2 → the RP
 * receives a PS256 JWS signed with the citizen's own QUALIFIED SIGN key ({@code x5c}) → {@link #verify} (contract §6.1)
 * returns «Миний мэдээлэл» (the app's dict as is, payload order). Same rules as the Go / TS / .NET SDKs
 * ({@code myqr_vectors.json}). No RP-API client here — only parsing and verification.
 *
 * <p>Thread-safe. The only shared state is the default revocation check's process-wide OCSP cache (GOOD answers,
 * at most 5 min / the response's nextUpdate). Network only for that default check (the leaf's AIA OCSP).
 */
public final class EidQr {
    /** Prefix of the citizen app's QR: {@code EIDMN-QR1:<token>}. */
    public static final String PREFIX = "EIDMN-QR1:";
    /** Expected {@code iss} of the presentation JWS. */
    public static final String DEFAULT_ISSUER = "https://ca.eidmongolia.mn";
    /** Subject Key Identifier of eID Mongolia Issuing CA (04) — the default {@link Trust#allowedIssuerSkis()}. */
    public static final String CITIZEN_ISSUING_CA_SKI = "b8a37f2c64ad677912db7d9e34f246358a2fb909";
    /** JWS {@code typ}. */
    public static final String JWS_TYPE = "eidmn-myqr+jwt";

    static final int MAX_JWS = 524288;
    static final int MAX_FIELDS = 128;
    static final int MAX_KEY_CHARS = 64;
    static final int MAX_VALUE_BYTES = 2048;
    static final int MAX_PHOTO_BYTES = 153600;
    static final long MAX_AGE_SECONDS = 300;
    static final long SKEW_SECONDS = 60;
    static final int MIN_RSA_BITS = 2048;

    private static final String OID_QC_STATEMENTS = "1.3.6.1.5.5.7.1.3";
    private static final String OID_KEY_USAGE = "2.5.29.15";
    private static final String OID_SUBJECT_ALT_NAME = "2.5.29.17";

    private static final Pattern TOKEN_RE = Pattern.compile("^[A-Za-z0-9_-]{43}$");
    private static final Pattern SEG_RE = Pattern.compile("^[A-Za-z0-9_-]+$");
    private static final Pattern SOURCE_RE = Pattern.compile("^[a-z0-9_-]{1,32}$");

    private EidQr() {
    }

    /** {@link #parse} result: the 43-character token and the trimmed QR string. */
    public record Parsed(String token, String qr) {
    }

    /**
     * What the presentation must match.
     *
     * @param rpUuid    your RP UUID ({@code aud}, case-insensitive)
     * @param sessionId the RP-API session id ({@code sid})
     * @param nonce     the nonce you sent (exact)
     * @param issuer    null = {@link #DEFAULT_ISSUER}
     * @param now       null = now
     */
    public record Expect(String rpUuid, String sessionId, String nonce, String issuer, Instant now) {
        public Expect(String rpUuid, String sessionId, String nonce) {
            this(rpUuid, sessionId, nonce, null, null);
        }
    }

    /** Revocation status of the leaf: "good" | "revoked" | "unknown" (an exception counts as "unknown"). */
    @FunctionalInterface
    public interface RevocationCheck {
        String status(X509Certificate leaf, X509Certificate issuer) throws Exception;
    }

    /**
     * Trust settings; every null field has a default.
     *
     * @param anchors            trusted roots (null/empty = the embedded Mongolian National Root CA)
     * @param intermediates      intermediate CAs (null = the embedded 02–04, Go CitizenIntermediatesPEM); x5c[1] is always only an intermediate candidate
     * @param allowedIssuerSkis  SKI (hex, ":" allowed) of the CA that issued the leaf (null/empty = {@link #CITIZEN_ISSUING_CA_SKI})
     * @param revocation         null = the leaf's AIA OCSP via {@link mn.eidmongolia.eid.OcspRevocationChecker} (hard-fail;
     *                           OCSP «unknown» = revoked, thisUpdate within 48 h — the Go / TS rule)
     * @param revocationSoftFail true accepts "unknown"
     */
    public record Trust(List<X509Certificate> anchors, List<X509Certificate> intermediates, List<String> allowedIssuerSkis,
                        RevocationCheck revocation, boolean revocationSoftFail) {
        public static final Trust DEFAULT = new Trust(null, null, null, null, false);
    }

    /** The citizen who signed (from the certificate subject). */
    public record Signer(X509Certificate certificate, String etsi, String givenName, String surname, String commonName) {
    }

    /**
     * A verified «Миний QR» presentation.
     *
     * @param jws         the raw compact JWS (audit / dispute)
     * @param claimsJson  the payload JSON as signed (iss, sub, aud, rp_name, sid, nonce, iat, exp, statement, data)
     * @param data        «Миний мэдээлэл» {@code fields} in payload order, keys as is
     * @param source      {@code data.source} (dan, passport, citizenid …)
     * @param photo       face JPEG, or null
     * @param signedAt    {@code iat}
     * @param sha256      hex SHA-256(signingInput) — equals the CA audit {@code qrsha}
     */
    public record Result(String jws, String claimsJson, List<Map.Entry<String, String>> data, String source, byte[] photo,
                         Signer signer, Instant signedAt, String sha256) {
    }

    /** Trims ASCII white space and checks {@code EIDMN-QR1:} + a 43-character base64url token; else QR_FORMAT_INVALID. */
    public static Parsed parse(String scanned) {
        String s = trimAscii(scanned == null ? "" : scanned);
        if (!s.startsWith(PREFIX) || !TOKEN_RE.matcher(s.substring(PREFIX.length())).matches()) {
            throw new EidQrException(EidQrException.FORMAT_INVALID, "not an eID «My QR»");
        }
        return new Parsed(s.substring(PREFIX.length()), s);
    }

    private static String trimAscii(String s) {
        int a = 0;
        int b = s.length();
        while (a < b && " \t\n\r\f\u000b".indexOf(s.charAt(a)) >= 0) a++;
        while (b > a && " \t\n\r\f\u000b".indexOf(s.charAt(b - 1)) >= 0) b--;
        return s.substring(a, b);
    }

    private static EidQrException err(String code, String reason) {
        return new EidQrException(code, reason);
    }

    /** {@link #verify(String, Expect, Trust)} with {@link Trust#DEFAULT}. */
    public static Result verify(String jws, Expect expect) {
        return verify(jws, expect, Trust.DEFAULT);
    }

    /**
     * Verifies the presentation JWS per contract §6.1, stopping at the first failure with an {@link EidQrException} code.
     * Verifies the received bytes — never re-serialises. Network only for the default revocation check.
     */
    public static Result verify(String jws, Expect expect, Trust trust) {
        if (expect == null) throw new NullPointerException("expect");
        // Trust first (Go NewValidator): a bad trust configuration is an IllegalArgumentException, whatever the JWS.
        Pool pool = Pool.of(trust == null ? Trust.DEFAULT : trust);
        Trust t = pool.trust;
        Instant now = expect.now() != null ? expect.now() : Instant.now();

        // 1. Structure.
        if (jws == null || jws.isEmpty() || jws.length() > MAX_JWS) throw err(EidQrException.JWS_MALFORMED, "JWS empty or too long");
        String[] seg = jws.split("\\.", -1);
        if (seg.length != 3) throw err(EidQrException.JWS_MALFORMED, "not a compact JWS");
        for (String x : seg) if (!SEG_RE.matcher(x).matches()) throw err(EidQrException.JWS_MALFORMED, "not a compact JWS");

        // 2–3. Header + x5c (Go parseQRHeader).
        Cert[] x5c = parseHeader(seg[0]);
        Cert leaf = x5c[0];

        // 4. Chain + leaf profile (Go qrChain).
        Cert issuer = checkChain(leaf, x5c[1], pool, now);

        // 5. Revocation.
        String status;
        try {
            status = t.revocation() != null ? t.revocation().status(leaf.x509, issuer.x509) : defaultRevocation(leaf, issuer);
        } catch (Exception e) {
            status = "unknown";
        }
        if ("revoked".equals(status)) throw err(EidQrException.CERT_REVOKED, "certificate revoked (" + leaf.serialRef() + ")");
        if (!"good".equals(status) && !t.revocationSoftFail()) {
            throw err(EidQrException.REVOCATION_UNKNOWN, "revocation status unknown (" + leaf.serialRef() + ")");
        }

        // 6. Signature: RSASSA-PSS SHA-256, MGF1-SHA-256, salt 32.
        byte[] signingInput = (seg[0] + "." + seg[1]).getBytes(StandardCharsets.US_ASCII);
        byte[] sig = b64UrlOrNull(seg[2]);
        boolean ok = false;
        if (sig != null && leaf.isRsa()) {
            try {
                Signature v = Signature.getInstance("RSASSA-PSS");
                v.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                v.initVerify(leaf.publicKey());
                v.update(signingInput);
                ok = v.verify(sig);
            } catch (Exception e) {
                ok = false;
            }
        }
        if (!ok) throw err(EidQrException.SIGNATURE_INVALID, "signature does not verify");

        // 7–12. Payload.
        byte[] pb = b64UrlOrNull(seg[1]);
        String ps = pb == null ? null : QrJson.utf8(pb);
        if (ps == null) throw err(EidQrException.JWS_MALFORMED, "payload is not base64url / UTF-8");
        List<QrJson.Member> c = QrJson.object(ps);
        if (c == null) throw err(EidQrException.JWS_MALFORMED, "payload is not a JSON object");
        String etsiAttr = leaf.subjectAttr(Cert.OID_SERIAL_NUMBER);
        String etsi = etsiAttr == null ? "" : etsiAttr;
        Checked ck = checkClaims(c, expect, etsi, now);
        // Strict JSON: no unpaired surrogate escape anywhere — the read claims rejected it already (QR_CLAIMS_INVALID /
        // QR_DATA_INVALID); this catches unknown claims, so claimsJson is safe for any JSON reader.
        if (QrJson.loneSurrogate(ps)) throw err(EidQrException.JWS_MALFORMED, "unpaired surrogate escape in the payload");
        Signer signer = new Signer(leaf.x509, etsi, opt(leaf, "2.5.4.42"), opt(leaf, "2.5.4.4"), opt(leaf, "2.5.4.3"));
        String sha = Text.hex(Cms.sha256(signingInput));
        return new Result(jws, ps, ck.data, ck.source, ck.photo, signer, Instant.ofEpochSecond(ck.iat), sha);
    }

    private static String opt(Cert c, String oid) {
        String v = c.subjectAttr(oid);
        return v == null || v.isEmpty() ? null : v;
    }

    /** Go {@code parseQRHeader}: exactly {alg: PS256, typ, x5c: [2 strict standard-base64 DER certificates]}. */
    private static Cert[] parseHeader(String seg0) {
        byte[] hb = b64UrlOrNull(seg0);
        String hs = hb == null ? null : QrJson.utf8(hb);
        if (hs == null) throw err(EidQrException.HEADER_INVALID, "header is not base64url / UTF-8");
        List<QrJson.Member> members = QrJson.object(hs);
        if (members == null) throw err(EidQrException.HEADER_INVALID, "header is not a JSON object");
        if (members.size() != 3) throw err(EidQrException.HEADER_INVALID, "header members are not exactly alg, typ, x5c");
        Map<String, String> h = QrJson.map(members);
        if (!"PS256".equals(QrJson.string(h.get("alg")))) throw err(EidQrException.HEADER_INVALID, "alg is not PS256");
        if (!JWS_TYPE.equals(QrJson.string(h.get("typ")))) throw err(EidQrException.HEADER_INVALID, "typ is not " + JWS_TYPE);
        List<String> x5c = QrJson.array(h.get("x5c"));
        if (x5c == null || x5c.size() != 2) throw err(EidQrException.HEADER_INVALID, "x5c is not an array of 2");
        Cert[] out = new Cert[2];
        for (int i = 0; i < 2; i++) {
            String e = QrJson.string(x5c.get(i));
            if (e == null || e.isEmpty()) throw err(EidQrException.HEADER_INVALID, "x5c element empty or not a string");
            byte[] der = stdB64OrNull(e);
            if (der == null) throw err(EidQrException.HEADER_INVALID, "x5c is not standard base64");
            try {
                out[i] = Cert.parse(der);
            } catch (RuntimeException x) {
                throw err(EidQrException.HEADER_INVALID, "x5c is not a certificate");
            }
        }
        return out;
    }

    /**
     * The resolved trust (Go {@code NewValidator}): anchors, intermediates and the issuer allowlist. A trust certificate
     * with a weak RSA key, or an allowlist entry that is not a hex key identifier, is a configuration error
     * ({@link IllegalArgumentException}).
     */
    private static final class Pool {
        final Trust trust;
        final List<Cert> anchors;
        final List<Cert> intermediates;
        final Set<String> allowed;

        private Pool(Trust trust, List<Cert> anchors, List<Cert> intermediates, Set<String> allowed) {
            this.trust = trust;
            this.anchors = anchors;
            this.intermediates = intermediates;
            this.allowed = allowed;
        }

        static Pool of(Trust t) {
            List<Cert> anchors = t.anchors() != null && !t.anchors().isEmpty() ? certs(t.anchors(), "anchors") : List.of(EidChain.nationalRoot());
            // Default = 02, 03, 04 (Go CitizenIntermediatesPEM) — not the organisation CA 05 the PAdES checks also load.
            List<Cert> inter = t.intermediates() != null ? certs(t.intermediates(), "intermediates") : EidChain.intermediates().subList(0, 3);
            Set<String> allowed = new HashSet<>();
            List<String> src = t.allowedIssuerSkis() != null && !t.allowedIssuerSkis().isEmpty() ? t.allowedIssuerSkis() : List.of(CITIZEN_ISSUING_CA_SKI);
            for (String s : src) {
                String k = (s == null ? "" : s).strip().replace(":", "").toLowerCase(Locale.ROOT);
                if (!isHex(k)) throw new IllegalArgumentException("eid: Trust.allowedIssuerSkis: \"" + s + "\" is not a hex key identifier");
                allowed.add(k);
            }
            return new Pool(t, anchors, inter, allowed);
        }

        private static List<Cert> certs(List<X509Certificate> l, String field) {
            List<Cert> out = new ArrayList<>();
            for (X509Certificate x : l) {
                Cert c;
                try {
                    if (x == null) throw new IllegalArgumentException("eid: Trust." + field + ": null certificate");
                    c = Cert.parse(x.getEncoded());
                } catch (CertificateEncodingException e) {
                    throw new IllegalArgumentException("eid: Trust." + field + ": certificate", e);
                }
                if (c.weakRsaKey()) {
                    throw new IllegalArgumentException("eid: Trust." + field + ": weak RSA key (< " + MIN_RSA_BITS + " bits or bad exponent; " + c.serialRef() + ")");
                }
                out.add(c);
            }
            return out;
        }

        private static boolean isHex(String s) {
            if (s.isEmpty() || s.length() % 2 != 0) return false;
            for (int i = 0; i < s.length(); i++) if (Text.hexVal(s.charAt(i)) < 0) return false;
            return true;
        }
    }

    /**
     * §6.1 step 4, Go {@code qrChain} rule for rule: the leaf is not a CA, an RSA key ≥ 2048 bits with an odd exponent ≥ 3,
     * one SERIALNUMBER and one CN at most, x5c[1] without a weak RSA key, validity ± 60 s, KeyUsage contentCommitment,
     * level ≥ QUALIFIED (qcStatements); then every chain leaf → (x5c[1] ∪ intermediates) → anchors as Go crypto/x509
     * {@code Verify} builds them ({@link #goChains}), without the ones through a CA with name constraints or an unknown
     * critical extension; the first remaining chain whose direct issuer's key identifier is allowed wins. Returns that
     * issuer.
     */
    private static Cert checkChain(Cert leaf, Cert extra, Pool pool, Instant now) {
        if (leaf.isCa()) throw err(EidQrException.CHAIN_INVALID, "the leaf is a CA certificate");
        if (!leaf.isRsa() || leaf.weakRsaKey()) throw err(EidQrException.CHAIN_INVALID, "not an RSA ≥ 2048 key (or bad exponent)");
        // The identity must not depend on which duplicate a parser picks.
        if (leaf.subjectAttrCount(Cert.OID_SERIAL_NUMBER) > 1 || leaf.subjectAttrCount(Cert.OID_COMMON_NAME) > 1) {
            throw err(EidQrException.CHAIN_INVALID, "subject has more than one SERIALNUMBER or CN (" + leaf.serialRef() + ")");
        }
        if (extra.weakRsaKey()) throw err(EidQrException.CHAIN_INVALID, "x5c[1] weak RSA key (" + extra.serialRef() + ")");
        Instant nb = leaf.x509.getNotBefore().toInstant();
        Instant na = leaf.x509.getNotAfter().toInstant();
        if (now.plusSeconds(SKEW_SECONDS).isBefore(nb) || now.minusSeconds(SKEW_SECONDS).isAfter(na)) {
            throw err(EidQrException.CHAIN_INVALID, "certificate not valid now (" + leaf.serialRef() + ")");
        }
        boolean[] ku = leaf.x509.getKeyUsage();
        if (leaf.extensionValue(OID_KEY_USAGE) == null || ku == null || ku.length < 2 || !ku[1]) {
            throw err(EidQrException.CHAIN_INVALID, "KeyUsage without contentCommitment");
        }
        if (!isQualified(leaf)) throw err(EidQrException.CHAIN_INVALID, "certificate is not QUALIFIED (qcStatements missing, without QcCompliance or malformed)");
        // Chain time: now clamped into the leaf's validity (Go chainTime) — the CAs get no clock skew.
        Instant at = now.isBefore(nb) ? nb : now.isAfter(na) ? na : now;
        List<Cert> inter = new ArrayList<>();
        inter.add(extra);
        inter.addAll(pool.intermediates);
        String[] hint = new String[1];
        List<List<Cert>> chains = goChains(leaf, pool.anchors, inter, at, hint);
        if (chains.isEmpty()) {
            throw err(EidQrException.CHAIN_INVALID, "the chain does not reach a trusted root" + (hint[0] == null ? "" : " (" + hint[0] + ")"));
        }
        if (leaf.hasUnhandledCritical()) throw err(EidQrException.CHAIN_INVALID, "unknown critical extension (" + leaf.serialRef() + ")");
        // Fail-closed (Go caFailClosed): drop chains through a CA (anchor included) with name constraints or an unknown
        // critical extension; then the issuer allowlist over the remaining chains, by the issuer's own key identifier (its
        // SKI, else RFC 5280 method 1) — never the leaf's AKI.
        boolean any = false;
        String reason = null;
        for (List<Cert> ch : chains) {
            String bad = null;
            for (Cert ca : ch.subList(1, ch.size())) {
                if (ca.extensionValue(Cert.OID_NAME_CONSTRAINTS) != null) bad = "CA with name constraints (" + ca.serialRef() + ")";
                else if (ca.hasUnhandledCritical()) bad = "CA with an unknown critical extension (" + ca.serialRef() + ")";
                if (bad != null) break;
            }
            if (bad != null) {
                if (reason == null) reason = bad;
                continue;
            }
            any = true;
            if (ch.size() < 2) continue;
            Cert is = ch.get(1);
            if (pool.allowed.contains(Text.hex(is.keyIdentifier()))) return is;
        }
        if (!any) throw err(EidQrException.CHAIN_INVALID, "no valid chain: " + reason);
        throw err(EidQrException.CHAIN_INVALID, "issuing CA not allowed");
    }

    /** Go crypto/x509 {@code maxChainSignatureChecks}. */
    private static final int MAX_SIGNATURE_CHECKS = 100;

    /**
     * Go crypto/x509 {@code Certificate.Verify} with {@code KeyUsages: [Any]}: every chain leaf → … → anchor at [at],
     * depth first, anchors before intermediates at each step, parents in Go {@code findPotentialParents} order (AKI = SKI,
     * then one of them absent, then mismatched — a mismatch does not exclude a parent). A parent must have the child's
     * issuer name byte for byte, pass Go {@code CheckSignatureFrom} ({@link Cert#issuedBy}: v3 needs basicConstraints,
     * cA, keyCertSign when keyUsage has any bit, a SHA-2 RSA / RSASSA-PSS / ECDSA signature) and Go {@code isValid}
     * (validity at [at] without skew, an intermediate must be a CA, pathLenConstraint), and must not repeat a certificate
     * of the chain (Go {@code alreadyInChain}: same subject, key and subjectAltName). A leaf that is itself an anchor
     * yields the chain [leaf].
     */
    static List<List<Cert>> goChains(Cert leaf, List<Cert> anchors, List<Cert> intermediates, Instant at, String[] hint) {
        List<Cert> roots = distinct(anchors);
        List<List<Cert>> out = new ArrayList<>();
        if (roots.contains(leaf)) {
            out.add(List.of(leaf));
            return out;
        }
        List<Cert> chain = new ArrayList<>();
        chain.add(leaf);
        buildChains(chain, roots, distinct(intermediates), at, new int[1], out, hint);
        return out;
    }

    private static void buildChains(List<Cert> chain, List<Cert> roots, List<Cert> inters, Instant at, int[] checks, List<List<Cert>> out,
                                    String[] hint) {
        Cert child = chain.get(chain.size() - 1);
        for (int pass = 0; pass < 2; pass++) {
            boolean root = pass == 0;
            for (Cert cand : potentialParents(root ? roots : inters, child)) {
                if (alreadyInChain(cand, chain)) continue;
                if (++checks[0] > MAX_SIGNATURE_CHECKS) return;
                String bad = !child.issuedBy(cand) ? "issuer signature / CA rights"
                    : at.isBefore(cand.x509.getNotBefore().toInstant()) || at.isAfter(cand.x509.getNotAfter().toInstant()) ? "CA not valid at the chain time"
                    : !root && !cand.isCa() ? "intermediate is not a CA"
                    : !cand.allowsPath(chain.size() - 1) ? "pathLenConstraint exceeded" : null;
                if (bad != null) {
                    if (hint[0] == null) hint[0] = bad + " (" + cand.serialRef() + ")";
                    continue;
                }
                List<Cert> next = new ArrayList<>(chain);
                next.add(cand);
                if (root) out.add(next);
                else buildChains(next, roots, inters, at, checks, out, hint);
            }
        }
    }

    /** Go {@code CertPool.AddCert}: one entry per distinct certificate (by DER), first occurrence kept. */
    private static List<Cert> distinct(List<Cert> l) {
        List<Cert> out = new ArrayList<>();
        for (Cert c : l) if (!out.contains(c)) out.add(c);
        return out;
    }

    private static List<Cert> potentialParents(List<Cert> pool, Cert child) {
        byte[] aki = keyId(child, true);
        List<Cert> match = new ArrayList<>();
        List<Cert> one = new ArrayList<>();
        List<Cert> mismatch = new ArrayList<>();
        for (Cert p : pool) {
            if (!Arrays.equals(p.rawSubject, child.rawIssuer)) continue;
            byte[] ski = keyId(p, false);
            if (Arrays.equals(ski, aki)) match.add(p);
            else if (ski.length == 0 || aki.length == 0) one.add(p);
            else mismatch.add(p);
        }
        match.addAll(one);
        match.addAll(mismatch);
        return match;
    }

    private static byte[] keyId(Cert c, boolean authority) {
        try {
            return authority ? c.authorityKeyId() : c.subjectKeyId();
        } catch (RuntimeException e) {
            return new byte[0];
        }
    }

    private static boolean alreadyInChain(Cert cand, List<Cert> chain) {
        byte[] san = cand.extensionValue(OID_SUBJECT_ALT_NAME);
        for (Cert c : chain) {
            if (!Arrays.equals(cand.rawSubject, c.rawSubject) || !Arrays.equals(cand.rawSubjectPublicKeyInfo, c.rawSubjectPublicKeyInfo)) continue;
            byte[] other = c.extensionValue(OID_SUBJECT_ALT_NAME);
            if (san == null && other == null) return true;
            if (san == null || other == null) return false;
            if (Arrays.equals(san, other)) return true;
        }
        return false;
    }

    /** DER content of OID 0.4.0.1862.1.1 (QcCompliance). */
    private static final byte[] QC_COMPLIANCE = {0x04, 0x00, (byte) 0x8e, 0x46, 0x01, 0x01};

    /**
     * Go {@code CertificateLevelOf(leaf, RAW_DIGEST_SIGNATURE)} ≥ QUALIFIED: qcStatements present, its value a DER
     * SEQUENCE (nothing after it) of elements whose tag number is 16 (Go does not check the class or the constructed
     * bit), each starting with an OBJECT IDENTIFIER (Go encoding/asn1 limits: minimal tag and length, sub-identifiers ≤
     * 2^31 − 1 minimally encoded; bytes after the OID ignored), and one of them QcCompliance. Absent → ADVANCED (false);
     * malformed → false (Go: error).
     */
    static boolean isQualified(Cert c) {
        byte[] v = c.extensionValue(OID_QC_STATEMENTS);
        if (v == null) return false;
        int[] seq = asn1(v, 0, v.length);
        if (seq == null || seq[0] != 0 || seq[1] != 1 || seq[2] != 16 || seq[4] != v.length) return false;
        boolean compliance = false;
        for (int p = seq[3]; p < seq[4]; ) {
            int[] st = asn1(v, p, seq[4]);
            if (st == null || st[2] != 16) return false;
            int[] oid = asn1(v, st[3], st[4]);
            if (oid == null || oid[0] != 0 || oid[1] != 0 || oid[2] != 6 || !oidContent(v, oid[3], oid[4])) return false;
            compliance |= Arrays.equals(Arrays.copyOfRange(v, oid[3], oid[4]), QC_COMPLIANCE);
            p = st[4];
        }
        return compliance;
    }

    /**
     * Go encoding/asn1 {@code parseTagAndLength} at b[off, lim): {class, constructed (0/1), tag number, content start,
     * end}, or null (truncated, non-minimal tag or length, indefinite length).
     */
    private static int[] asn1(byte[] b, int off, int lim) {
        if (off >= lim) return null;
        int b0 = b[off++] & 0xff;
        int tag = b0 & 0x1f;
        if (tag == 0x1f) {
            long t = base128(b, off, lim);
            if (t < 0) return null;
            off = (int) (t >>> 32);
            tag = (int) t;
            if (tag < 0x1f) return null;
        }
        if (off >= lim) return null;
        int l0 = b[off++] & 0xff;
        long len;
        if ((l0 & 0x80) == 0) {
            len = l0;
        } else {
            int n = l0 & 0x7f;
            if (n == 0) return null;
            len = 0;
            for (int i = 0; i < n; i++) {
                if (off >= lim || len >= 1 << 23) return null;
                len = (len << 8) | (b[off++] & 0xff);
                if (len == 0) return null;
            }
            if (len < 0x80) return null;
        }
        if (len > lim - off) return null;
        return new int[] {b0 >> 6, (b0 >> 5) & 1, tag, off, off + (int) len};
    }

    /** Go {@code parseBase128Int}: (next offset << 32) | value, or -1 (> 5 bytes, leading 0x80, > 2^31 − 1, truncated). */
    private static long base128(byte[] b, int off, int lim) {
        long v = 0;
        for (int shifted = 0; off < lim; shifted++) {
            if (shifted == 5) return -1;
            int x = b[off] & 0xff;
            if (shifted == 0 && x == 0x80) return -1;
            v = (v << 7) | (x & 0x7f);
            off++;
            if ((x & 0x80) == 0) return v > Integer.MAX_VALUE ? -1 : ((long) off << 32) | v;
        }
        return -1;
    }

    /** Go {@code parseObjectIdentifier}: non-empty, every sub-identifier a valid {@link #base128}. */
    private static boolean oidContent(byte[] b, int off, int end) {
        if (off >= end) return false;
        while (off < end) {
            long t = base128(b, off, end);
            if (t < 0) return false;
            off = (int) (t >>> 32);
        }
        return true;
    }

    /** The shared default checker (its cache spans calls), created on first use. */
    private static final class DefaultOcsp {
        static final OcspRevocationChecker CHECKER = OcspRevocationChecker.builder().bindCertId(true).build();
    }

    /**
     * Default revocation: the leaf's AIA OCSP by the RP SDK's {@link OcspRevocationChecker} — the Go {@code qrRevocation}
     * + {@code NewOCSPChecker} rule: OCSP «unknown» (the issuer never issued that serial) counts as revoked, thisUpdate
     * must be within 48 h (+5 min skew), 2 s / 3 s timeouts; plus the CertID issuer-hash binding the old check had
     * ({@link OcspRevocationChecker.Builder#bindCertId}). No acceptable answer → "unknown". (Before 0.2.0 this used the
     * PAdES LTV rule: «unknown» → QR_REVOCATION_UNKNOWN and a 24 h window; the LTV rule itself is unchanged.)
     */
    static String defaultRevocation(Cert leaf, Cert issuer) {
        return revocationStatus(DefaultOcsp.CHECKER, leaf, issuer);
    }

    /** [checker]'s answer as the {@link RevocationCheck} string ("good" | "revoked" | "unknown"). */
    static String revocationStatus(OcspRevocationChecker checker, Cert leaf, Cert issuer) {
        try {
            RevocationStatus s = checker.check(leaf.x509, issuer.x509);
            return s == RevocationStatus.GOOD ? "good" : s == RevocationStatus.REVOKED ? "revoked" : "unknown";
        } catch (EidException e) {
            return "unknown";
        }
    }

    private static final class Checked {
        long iat;
        List<Map.Entry<String, String>> data;
        String source;
        byte[] photo;
    }

    /** Go time: seconds from 0001-01-01 to the Unix epoch ({@code unixToInternal}). */
    private static final long UNIX_TO_INTERNAL = 62135596800L;

    /** §6.1 steps 7–12 on the payload members (Go {@code parseQRPayload}; same checks, same order of error codes). */
    static Checked checkClaims(List<QrJson.Member> members, Expect expect, String etsi, Instant now) {
        Map<String, String> c = QrJson.map(members);
        String iss = QrJson.string(c.get("iss"));
        String sub = QrJson.string(c.get("sub"));
        String aud = QrJson.string(c.get("aud"));
        String rpName = QrJson.string(c.get("rp_name"));
        String sid = QrJson.string(c.get("sid"));
        String nonce = QrJson.string(c.get("nonce"));
        String statement = QrJson.string(c.get("statement"));
        if (iss == null || sub == null || aud == null || rpName == null || sid == null || nonce == null || statement == null) {
            throw err(EidQrException.CLAIMS_INVALID, "iss/sub/aud/rp_name/sid/nonce/statement are not strings");
        }
        Long iat = QrJson.integer(c.get("iat"));
        Long exp = QrJson.integer(c.get("exp"));
        if (iat == null || exp == null) throw err(EidQrException.CLAIMS_INVALID, "iat/exp are not integers");
        String wantIss = expect.issuer() == null || expect.issuer().isEmpty() ? DEFAULT_ISSUER : expect.issuer();
        if (!iss.equals(wantIss)) throw err(EidQrException.CLAIMS_INVALID, "iss mismatch");
        if (sub.isEmpty() || !sub.equals(etsi)) throw err(EidQrException.CLAIMS_INVALID, "sub does not match the certificate serialNumber");
        if (!statement.equals(statement(rpName))) throw err(EidQrException.CLAIMS_INVALID, "statement does not match the template");
        // 8–10.
        if (expect.rpUuid() == null || expect.rpUuid().isEmpty() || !equalFold(aud, expect.rpUuid())) {
            throw err(EidQrException.AUDIENCE_MISMATCH, "aud (RP UUID) mismatch");
        }
        if (expect.sessionId() == null || expect.sessionId().isEmpty() || !sid.equals(expect.sessionId())) {
            throw err(EidQrException.SESSION_MISMATCH, "sid mismatch");
        }
        if (expect.nonce() == null || expect.nonce().isEmpty() || !nonce.equals(expect.nonce())) {
            throw err(EidQrException.NONCE_MISMATCH, "nonce mismatch");
        }
        // 11. int64 arithmetic exactly as Go: exp − iat wraps; time.Unix(s, 0) keeps s + 62135596800 in an int64 (wraps),
        // Time.Add saturates; whole seconds compared (iat has no fraction, so now's fraction never decides).
        long span = exp - iat;
        if (span <= 0 || span > MAX_AGE_SECONDS) throw err(EidQrException.CLAIMS_INVALID, "exp − iat is not in (0, 300]");
        long nowSec = now.getEpochSecond() + UNIX_TO_INTERNAL;
        if (iat + UNIX_TO_INTERNAL > nowSec + SKEW_SECONDS) throw err(EidQrException.NOT_YET_VALID, "iat in the future");
        long expSec = exp + UNIX_TO_INTERNAL;
        long expEnd = expSec + SKEW_SECONDS;
        if (expEnd < expSec) expEnd = Long.MAX_VALUE;
        if (nowSec >= expEnd) throw err(EidQrException.EXPIRED, "presentation expired");
        // 12.
        Checked out = checkData(c.get("data"));
        out.iat = iat;
        return out;
    }

    /**
     * Go {@code strings.EqualFold}: equal under simple Unicode case folding, code point by code point (ASCII letters by
     * case; e.g. KELVIN SIGN = k, LONG S = s; U+0130 / U+0131 fold only to themselves).
     */
    static boolean equalFold(String s, String t) {
        int i = 0;
        int j = 0;
        while (i < s.length() && j < t.length()) {
            int sr = s.codePointAt(i);
            int tr = t.codePointAt(j);
            i += Character.charCount(sr);
            j += Character.charCount(tr);
            if (sr == tr) continue;
            if (tr < sr) {
                int x = tr;
                tr = sr;
                sr = x;
            }
            if (tr < 0x80) {
                if (sr >= 'A' && sr <= 'Z' && tr == sr + 'a' - 'A') continue;
                return false;
            }
            if (simpleFold(sr) != simpleFold(tr)) return false;
        }
        return i == s.length() && j == t.length();
    }

    private static int simpleFold(int r) {
        return r == 0x130 || r == 0x131 ? r : Character.toLowerCase(Character.toUpperCase(r));
    }

    static String statement(String rpName) {
        return "Та " + rpName + "-д «Миний мэдээлэл» хэсгийн бүх мэдээллийг хуваалцах гэж байна";
    }

    /** Go {@code parseQRData} (§6.1 step 12, §1.3 limits). Error texts carry no key or value. */
    private static Checked checkData(String raw) {
        List<QrJson.Member> members = QrJson.object(raw);
        if (members == null) throw err(EidQrException.DATA_INVALID, "data is not an object");
        for (QrJson.Member m : members) {
            if (!m.key().equals("source") && !m.key().equals("fields") && !m.key().equals("photo")) {
                throw err(EidQrException.DATA_INVALID, "extra member in data");
            }
        }
        Map<String, String> o = QrJson.map(members);
        String source = QrJson.string(o.get("source"));
        if (source == null || !SOURCE_RE.matcher(source).matches()) throw err(EidQrException.DATA_INVALID, "source invalid");
        List<QrJson.Member> fields = QrJson.object(o.get("fields"));
        if (fields == null) throw err(EidQrException.DATA_INVALID, "fields is not an object");
        if (fields.size() > MAX_FIELDS) throw err(EidQrException.DATA_INVALID, "fields > 128");
        List<Map.Entry<String, String>> list = new ArrayList<>();
        for (QrJson.Member f : fields) {
            String key = f.key();
            if (!keyOk(key)) throw err(EidQrException.DATA_INVALID, "key invalid (1–64 code points, no control characters)");
            String val = QrJson.string(f.raw());
            if (val == null) throw err(EidQrException.DATA_INVALID, "value is not a string");
            if (val.getBytes(StandardCharsets.UTF_8).length > MAX_VALUE_BYTES || val.indexOf('\0') >= 0) {
                throw err(EidQrException.DATA_INVALID, "value > 2048 bytes or contains U+0000");
            }
            list.add(new AbstractMap.SimpleImmutableEntry<>(key, val));
        }
        byte[] photo = null;
        if (o.containsKey("photo")) {
            String photoB64 = QrJson.string(o.get("photo"));
            if (photoB64 == null) throw err(EidQrException.DATA_INVALID, "photo is not a string");
            photo = stdB64OrNull(photoB64);
            if (photo == null || photo.length > MAX_PHOTO_BYTES || photo.length < 3 || photo[0] != (byte) 0xFF || photo[1] != (byte) 0xD8
                || photo[2] != (byte) 0xFF) {
                throw err(EidQrException.DATA_INVALID, "photo is not a strict base64 JPEG ≤ 150 KiB");
            }
        }
        // §1.3: empty fields require a photo.
        if (list.isEmpty() && photo == null) throw err(EidQrException.DATA_INVALID, "fields empty and no photo");
        Checked out = new Checked();
        out.data = Collections.unmodifiableList(list);
        out.source = source;
        out.photo = photo;
        return out;
    }

    private static boolean keyOk(String k) {
        int n = 0;
        for (int i = 0; i < k.length(); ) {
            int r = k.codePointAt(i);
            if (r <= 0x1F || (r >= 0x7F && r <= 0x9F) || r == 0xFFFD) return false; // CA checkMyQRKey
            n++;
            i += Character.charCount(r);
        }
        return n >= 1 && n <= MAX_KEY_CHARS;
    }

    /**
     * Go {@code base64.RawURLEncoding.Strict()}: unpadded base64url whose unused trailing bits are zero (canonical) — the
     * JDK decoder ignores those bits, so the re-encoding must give the same string.
     */
    static byte[] b64UrlOrNull(String s) {
        if (!SEG_RE.matcher(s).matches() || s.length() % 4 == 1) return null;
        byte[] b;
        try {
            b = Base64.getUrlDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b).equals(s) ? b : null;
    }

    /** Strict standard base64 (padded, no line breaks, canonical): re-encoding must give the same string. */
    static byte[] stdB64OrNull(String s) {
        if (s.length() % 4 != 0) return null;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            boolean ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=';
            if (!ok) return null;
        }
        byte[] b;
        try {
            b = Base64.getDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return Base64.getEncoder().encodeToString(b).equals(s) ? b : null;
    }

    /** Certificate serial as lowercase hex without leading zeros (test stubs key revocation by it). */
    static String serialHex(X509Certificate c) {
        BigInteger s = c.getSerialNumber();
        return s.toString(16);
    }
}
