package mn.eidmongolia.eid.pades.validate;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import mn.eidmongolia.eid.internal.Cert;
import mn.eidmongolia.eid.internal.Der;

/**
 * TEST ONLY — a tiny P-256 PKI for the corpus-v16 revocation rules: certificates with chosen extensions, CRLs with CRL
 * and entry extensions, OCSP responses. Every certificate goes through {@link Cert#parse}.
 */
final class V16Pki {
    private V16Pki() {
    }

    static final String ECDSA_SHA256 = "1.2.840.10045.4.3.2";

    static KeyPair ec() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] name(String cn) {
        return Der.seq(Der.set(Der.seq(Der.oid("2.5.4.3"), Der.tlv(Der.UTF8_STRING, cn.getBytes(StandardCharsets.UTF_8)))));
    }

    static byte[] ext(String oid, boolean critical, byte[] value) {
        return critical ? Der.seq(Der.oid(oid), Der.bool(true), Der.octets(value)) : Der.seq(Der.oid(oid), Der.octets(value));
    }

    static byte[] alg() {
        return Der.seq(Der.oid(ECDSA_SHA256));
    }

    static byte[] sign(PrivateKey k, byte[] tbs) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(k);
            s.update(tbs);
            return s.sign();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] bits(byte[] b) {
        byte[] out = new byte[b.length + 1];
        System.arraycopy(b, 0, out, 1, b.length);
        return Der.tlv(Der.BIT_STRING, out);
    }

    static byte[] utc(String t) {
        return Der.tlv(Der.UTC_TIME, t.getBytes(StandardCharsets.US_ASCII));
    }

    static byte[] gt(String t) {
        return Der.tlv(Der.GENERALIZED_TIME, t.getBytes(StandardCharsets.US_ASCII));
    }

    static byte[] keyId(KeyPair k) {
        try {
            return MessageDigest.getInstance("SHA-1").digest(k.getPublic().getEncoded());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ── extensions ──

    static byte[] caExt() {
        return ext("2.5.29.19", true, Der.seq(Der.bool(true)));
    }

    /** keyUsage keyCertSign + cRLSign. */
    static byte[] caKu() {
        return ext("2.5.29.15", true, Der.tlv(Der.BIT_STRING, new byte[] {1, 0x06}));
    }

    /** keyUsage keyCertSign only (no cRLSign). */
    static byte[] certSignOnlyKu() {
        return ext("2.5.29.15", true, Der.tlv(Der.BIT_STRING, new byte[] {2, 0x04}));
    }

    /** keyUsage digitalSignature. */
    static byte[] leafKu() {
        return ext("2.5.29.15", true, Der.tlv(Der.BIT_STRING, new byte[] {7, (byte) 0x80}));
    }

    static byte[] ski(KeyPair k) {
        return ext("2.5.29.14", false, Der.octets(keyId(k)));
    }

    static byte[] ekuOcspSigning() {
        return ext("2.5.29.37", false, Der.seq(Der.oid("1.3.6.1.5.5.7.3.9")));
    }

    static byte[] ocspNoCheck() {
        return ext("1.3.6.1.5.5.7.48.1.5", false, Der.nullValue());
    }

    /** DistributionPointName fullName [0] { uniformResourceIdentifier [6] } wrapped in distributionPoint [0]. */
    static byte[] dpName(String uri) {
        return Der.tlv(Der.ctx(0), Der.tlv(Der.ctx(0), Der.tlv(0x86, uri.getBytes(StandardCharsets.US_ASCII))));
    }

    /** cRLDistributionPoints with one DP named [uri]; [reasons] adds reasons [1] (keyCompromise). */
    static byte[] cdp(String uri, boolean reasons) {
        byte[] dp = reasons ? Der.seq(dpName(uri), Der.tlv(0x81, new byte[] {6, 0x40})) : Der.seq(dpName(uri));
        return ext("2.5.29.31", false, Der.seq(dp));
    }

    static byte[] aia(String... ocspUrls) {
        List<byte[]> ads = new ArrayList<>();
        for (String u : ocspUrls) ads.add(Der.seq(Der.oid("1.3.6.1.5.5.7.48.1"), Der.tlv(0x86, u.getBytes(StandardCharsets.US_ASCII))));
        return ext("1.3.6.1.5.5.7.1.1", false, Der.seq(ads.toArray(new byte[0][])));
    }

    /** A v3 certificate (UTCTime validity [nb]…[na]) signed by [signer]. */
    static Cert cert(String subject, String issuer, KeyPair key, PrivateKey signer, long serial, String nb, String na, byte[]... exts) {
        byte[] tbs = Der.seq(Der.tlv(Der.ctx(0), Der.integer(2)), Der.integer(BigInteger.valueOf(serial)), alg(), name(issuer),
            Der.seq(utc(nb), utc(na)), name(subject), key.getPublic().getEncoded(), Der.tlv(Der.ctx(3), Der.seq(exts)));
        return Cert.parse(Der.seq(tbs, alg(), bits(sign(signer, tbs))));
    }

    // ── CRL ──

    /** RevokedCertificate { serial, revocationDate, [extensions] }. */
    static byte[] entry(long serial, String time, byte[]... exts) {
        return exts.length == 0 ? Der.seq(Der.integer(BigInteger.valueOf(serial)), utc(time))
            : Der.seq(Der.integer(BigInteger.valueOf(serial)), utc(time), Der.seq(exts));
    }

    static byte[] reasonCode(int r) {
        return ext("2.5.29.21", false, Der.tlv(Der.ENUMERATED, new byte[] {(byte) r}));
    }

    static byte[] invalidityDate() {
        return ext("2.5.29.24", false, gt("20261001000000Z"));
    }

    static byte[] aki(KeyPair issuer) {
        return ext("2.5.29.35", false, Der.seq(Der.tlv(0x80, keyId(issuer))));
    }

    static byte[] crlNumber() {
        return ext("2.5.29.20", false, Der.integer(7));
    }

    /** A v2 CRL of [issuer] (thisUpdate / nextUpdate given) signed by [key]. */
    static byte[] crl(byte[] issuerName, PrivateKey key, String thisUpdate, String nextUpdate, List<byte[]> entries, byte[]... exts) {
        List<byte[]> f = new ArrayList<>();
        f.add(Der.integer(1));
        f.add(alg());
        f.add(issuerName);
        f.add(utc(thisUpdate));
        f.add(utc(nextUpdate));
        if (!entries.isEmpty()) f.add(Der.seq(entries.toArray(new byte[0][])));
        if (exts.length > 0) f.add(Der.tlv(Der.ctx(0), Der.seq(exts)));
        byte[] tbs = Der.seq(f.toArray(new byte[0][]));
        return Der.seq(tbs, alg(), bits(sign(key, tbs)));
    }

    // ── OCSP ──

    /** A BasicOCSPResponse for [cert] (issuer [issuer]); status "good" | "unknown" | "revoked" (+ [revokedAt], [reason] ≥ 0). */
    static byte[] ocsp(Cert cert, Cert issuer, String status, String revokedAt, int reason, String thisUpdate, String nextUpdate, String producedAt,
                       PrivateKey signer, Cert embedded) {
        byte[] certId;
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] nameHash = sha1.digest(issuer.rawSubject);
            byte[] keyHash = MessageDigest.getInstance("SHA-1").digest(issuer.publicKeyBits);
            certId = Der.seq(Der.seq(Der.oid("1.3.14.3.2.26"), Der.nullValue()), Der.octets(nameHash), Der.octets(keyHash), Der.integer(cert.serial));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        byte[] st;
        if (status.equals("good")) {
            st = Der.tlv(0x80, new byte[0]);
        } else if (status.equals("unknown")) {
            st = Der.tlv(0x82, new byte[0]);
        } else {
            st = reason < 0 ? Der.tlv(Der.ctx(1), gt(revokedAt))
                : Der.tlv(Der.ctx(1), Der.concat(gt(revokedAt), Der.tlv(Der.ctx(0), Der.tlv(Der.ENUMERATED, new byte[] {(byte) reason}))));
        }
        byte[] single = Der.seq(certId, st, gt(thisUpdate), Der.tlv(Der.ctx(0), gt(nextUpdate)));
        byte[] tbs = Der.seq(Der.tlv(Der.ctx(1), embedded != null ? embedded.rawSubject : issuer.rawSubject), gt(producedAt), Der.seq(single));
        byte[] basic = embedded == null ? Der.seq(tbs, alg(), bits(sign(signer, tbs)))
            : Der.seq(tbs, alg(), bits(sign(signer, tbs)), Der.tlv(Der.ctx(0), Der.seq(embedded.raw)));
        return Der.seq(Der.tlv(Der.ENUMERATED, new byte[] {0}), Der.tlv(Der.ctx(0), Der.seq(Der.oid("1.3.6.1.5.5.7.48.1.1"), Der.octets(basic))));
    }
}
