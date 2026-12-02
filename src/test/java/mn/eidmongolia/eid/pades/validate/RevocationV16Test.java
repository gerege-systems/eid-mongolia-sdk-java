package mn.eidmongolia.eid.pades.validate;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import mn.eidmongolia.eid.internal.Cert;
import mn.eidmongolia.eid.internal.CrlScope;
import mn.eidmongolia.eid.internal.Der;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Corpus-v16 revocation rules (Go reference v0.33.0 revocation.go, ltv.go, validate.go, trust.go, validatepdf.go): CRL
 * scope (RFC 5280 §6.3.3), delegated OCSP responders (RFC 6960 §4.2.2.2), revocation reasons and merging, the benign
 * TSA revocation rule, TSA LTV coverage, and online OCSP "unknown" as no answer. The corpus covers each rule end to end;
 * these pin the decision tables.
 */
public class RevocationV16Test {
    static final String NB = "260101000000Z";
    static final String NA = "310101000000Z";
    static final String THIS = "261014030000Z"; // T − 1 h
    static final String NEXT = "261113040000Z"; // T + 30 d
    static final Instant T = Instant.parse("2026-10-14T04:00:00Z");
    static final Instant NOW = T.plusSeconds(30);
    static final String URI = "http://crl.pki.test/ca.crl";

    static java.security.KeyPair caKey;
    static java.security.KeyPair otherKey;
    static Cert ca;
    static Cert caNoCrlSign;
    static Cert other;
    static Cert leaf;
    static Cert leafNoCdp;
    static Cert leafReasons;
    static Cert subCa;
    static Cert tsa;

    @BeforeClass
    public static void pki() {
        caKey = V16Pki.ec();
        otherKey = V16Pki.ec();
        java.security.KeyPair k = V16Pki.ec();
        ca = V16Pki.cert("TEST ONLY CA", "TEST ONLY CA", caKey, caKey.getPrivate(), 1, NB, NA, V16Pki.caExt(), V16Pki.caKu(), V16Pki.ski(caKey));
        caNoCrlSign = V16Pki.cert("TEST ONLY CA", "TEST ONLY CA", caKey, caKey.getPrivate(), 2, NB, NA, V16Pki.caExt(), V16Pki.certSignOnlyKu(),
            V16Pki.ski(caKey));
        other = V16Pki.cert("TEST ONLY CA 2", "TEST ONLY CA 2", otherKey, otherKey.getPrivate(), 3, NB, NA, V16Pki.caExt(), V16Pki.caKu(),
            V16Pki.ski(otherKey));
        leaf = V16Pki.cert("TEST ONLY leaf", "TEST ONLY CA", k, caKey.getPrivate(), 100, NB, NA, V16Pki.leafKu(), V16Pki.cdp(URI, false),
            V16Pki.aia("http://ocsp.pki.test/1", "http://ocsp.pki.test/2"));
        leafNoCdp = V16Pki.cert("TEST ONLY leaf 2", "TEST ONLY CA", k, caKey.getPrivate(), 101, NB, NA, V16Pki.leafKu());
        leafReasons = V16Pki.cert("TEST ONLY leaf 3", "TEST ONLY CA", k, caKey.getPrivate(), 102, NB, NA, V16Pki.leafKu(), V16Pki.cdp(URI, true));
        subCa = V16Pki.cert("TEST ONLY sub CA", "TEST ONLY CA", k, caKey.getPrivate(), 103, NB, NA, V16Pki.caExt(), V16Pki.caKu(), V16Pki.cdp(URI, false));
        tsa = V16Pki.cert("TEST ONLY TSA", "TEST ONLY CA", k, caKey.getPrivate(), 104, NB, NA, V16Pki.leafKu());
    }

    private static byte[] crl(List<byte[]> entries, byte[]... exts) {
        return V16Pki.crl(ca.rawSubject, caKey.getPrivate(), THIS, NEXT, entries, exts);
    }

    private static int scope(byte[] der, Cert cert) {
        Revocation.Crl c = Revocation.parseCrl(der);
        assertNotNull("CRL parses", c);
        return Revocation.crlScope(c, cert, ca);
    }

    private static byte[] idp(byte[]... fields) {
        return V16Pki.ext("2.5.29.28", true, Der.seq(fields));
    }

    private static final byte[] TRUE = {(byte) 0xff};

    @Test
    public void crlScopeExtensions() {
        List<byte[]> none = List.of();
        assertEquals("plain CRL", CrlScope.COMPLETE, scope(crl(none), leaf));
        // The live national CRL shape: AKI + CRL Number, entries (other serials) with a non-critical invalidity date.
        byte[] national = crl(List.of(V16Pki.entry(7, THIS, V16Pki.invalidityDate()), V16Pki.entry(8, THIS, V16Pki.invalidityDate())),
            V16Pki.aki(caKey), V16Pki.crlNumber());
        assertEquals("national shape", CrlScope.COMPLETE, scope(national, leaf));
        assertEquals("not listed", -1, Revocation.crlRevokedIn(Revocation.parseCrl(national), leaf, CrlScope.COMPLETE));
        assertEquals("unknown non-critical", CrlScope.COMPLETE, scope(crl(none, V16Pki.ext("1.2.3.4", false, Der.nullValue())), leaf));
        assertEquals("unknown critical", CrlScope.OUT_OF_SCOPE, scope(crl(none, V16Pki.ext("1.2.3.4", true, Der.nullValue())), leaf));
        assertEquals("delta CRL", CrlScope.PARTIAL, scope(crl(none, V16Pki.ext("2.5.29.27", true, Der.integer(1))), leaf));
        assertEquals("AKI of another key", CrlScope.OUT_OF_SCOPE, scope(crl(none, V16Pki.aki(otherKey)), leaf));
        assertEquals("entry certificateIssuer (indirect)", CrlScope.OUT_OF_SCOPE,
            scope(crl(List.of(V16Pki.entry(7, THIS, V16Pki.ext("2.5.29.29", true, Der.seq(Der.tlv(Der.ctx(4), ca.rawSubject)))))), leaf));
        assertEquals("unknown critical entry extension", CrlScope.OUT_OF_SCOPE,
            scope(crl(List.of(V16Pki.entry(7, THIS, V16Pki.ext("1.2.3.4", true, Der.nullValue())))), leaf));
        assertEquals("unknown non-critical entry extension", CrlScope.COMPLETE,
            scope(crl(List.of(V16Pki.entry(7, THIS, V16Pki.ext("1.2.3.4", false, Der.nullValue())))), leaf));
        // Another issuer's signature, or an issuer without cRLSign.
        byte[] forged = V16Pki.crl(ca.rawSubject, otherKey.getPrivate(), THIS, NEXT, none);
        assertEquals("not signed by the issuer", CrlScope.OUT_OF_SCOPE, scope(forged, leaf));
        assertEquals("issuer without cRLSign", CrlScope.OUT_OF_SCOPE, Revocation.crlScope(Revocation.parseCrl(crl(none)), leaf, caNoCrlSign));
        // A leaf whose every distribution point carries reasons: a CRL without an IDP does not cover every reason.
        assertEquals("DPs limited to reasons", CrlScope.PARTIAL, scope(crl(none), leafReasons));
    }

    @Test
    public void crlScopeIssuingDistributionPoint() {
        List<byte[]> none = List.of();
        byte[] dp = V16Pki.dpName(URI);
        byte[] otherDp = V16Pki.dpName("http://crl.pki.test/ca-part2.crl");
        assertEquals("IDP with the leaf's DP + userOnly", CrlScope.COMPLETE, scope(crl(none, idp(dp, Der.tlv(0x81, TRUE))), leaf));
        assertEquals("userOnly, a CA certificate", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(Der.tlv(0x81, TRUE))), subCa));
        assertEquals("caOnly, a leaf", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(Der.tlv(0x82, TRUE))), leaf));
        assertEquals("caOnly, a CA certificate", CrlScope.COMPLETE, scope(crl(none, idp(Der.tlv(0x82, TRUE))), subCa));
        assertEquals("another DP", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(otherDp)), leaf));
        assertEquals("a DP name, the certificate has no CDP", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(dp)), leafNoCdp));
        assertEquals("onlySomeReasons", CrlScope.PARTIAL, scope(crl(none, idp(dp, Der.tlv(0x83, new byte[] {6, 0x40}))), leaf));
        assertEquals("matching DP limited to reasons", CrlScope.PARTIAL, scope(crl(none, idp(dp)), leafReasons));
        assertEquals("indirectCRL", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(dp, Der.tlv(0x84, TRUE))), leaf));
        assertEquals("onlyContainsAttributeCerts", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(Der.tlv(0x85, TRUE))), leaf));
        assertEquals("userOnly and caOnly (malformed)", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(Der.tlv(0x81, TRUE), Der.tlv(0x82, TRUE))), leaf));
        assertEquals("BOOLEAN not 00 / ff (malformed)", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(Der.tlv(0x81, new byte[] {1}))), leaf));
        assertEquals("fields out of order (malformed)", CrlScope.OUT_OF_SCOPE, scope(crl(none, idp(Der.tlv(0x82, TRUE), dp)), leaf));
        assertEquals("empty IDP", CrlScope.COMPLETE, scope(crl(none, idp()), leaf));
    }

    @Test
    public void crlEntryReasons() {
        byte[] der = crl(List.of(V16Pki.entry(100, THIS, V16Pki.reasonCode(8)), V16Pki.entry(100, "261014020000Z", V16Pki.reasonCode(1))));
        Revocation.Crl c = Revocation.parseCrl(der);
        assertNotNull(c);
        assertEquals(List.of(8, 1), c.revokedReasons);
        assertEquals("complete: the first entry", 0, Revocation.crlRevokedIn(c, leaf, CrlScope.COMPLETE));
        assertEquals("partial: removeFromCRL skipped", 1, Revocation.crlRevokedIn(c, leaf, CrlScope.PARTIAL));
        assertEquals("out of scope: never", -1, Revocation.crlRevokedIn(c, leaf, CrlScope.OUT_OF_SCOPE));
        assertEquals("no reasonCode → unspecified", List.of(0), Revocation.parseCrl(crl(List.of(V16Pki.entry(100, THIS)))).revokedReasons);
        byte[] bad = crl(List.of(V16Pki.entry(100, THIS, V16Pki.ext("2.5.29.21", false, Der.tlv(Der.ENUMERATED, new byte[] {0, 1})))));
        assertNull("non-minimal reasonCode → the CRL does not parse (Go x509)", Revocation.parseCrl(bad));
    }

    private static Revocation.OcspResp resp(Cert responder, String producedAt) {
        Revocation.OcspResp r = new Revocation.OcspResp();
        r.certificate = responder;
        r.producedAt = producedAt == null ? Asn1.ZERO : Instant.parse(producedAt);
        return r;
    }

    @Test
    public void delegatedResponder() {
        java.security.KeyPair rk = V16Pki.ec();
        String p = "2026-10-14T04:00:00Z";
        Cert good = V16Pki.cert("TEST ONLY responder", "TEST ONLY CA", rk, caKey.getPrivate(), 200, NB, "300101000000Z", V16Pki.leafKu(),
            V16Pki.ekuOcspSigning(), V16Pki.ocspNoCheck());
        Cert noEku = V16Pki.cert("TEST ONLY responder", "TEST ONLY CA", rk, caKey.getPrivate(), 201, NB, "300101000000Z", V16Pki.leafKu(),
            V16Pki.ocspNoCheck());
        Cert noCheck = V16Pki.cert("TEST ONLY responder", "TEST ONLY CA", rk, caKey.getPrivate(), 202, NB, "300101000000Z", V16Pki.leafKu(),
            V16Pki.ekuOcspSigning());
        Cert expired = V16Pki.cert("TEST ONLY responder", "TEST ONLY CA", rk, caKey.getPrivate(), 203, NB, "260601000000Z", V16Pki.leafKu(),
            V16Pki.ekuOcspSigning(), V16Pki.ocspNoCheck());
        Cert otherCa = V16Pki.cert("TEST ONLY responder", "TEST ONLY CA 2", rk, otherKey.getPrivate(), 204, NB, "300101000000Z", V16Pki.leafKu(),
            V16Pki.ekuOcspSigning(), V16Pki.ocspNoCheck());
        Cert reissuedCa = V16Pki.cert("TEST ONLY CA", "TEST ONLY CA", caKey, caKey.getPrivate(), 5, NB, NA, V16Pki.caExt(), V16Pki.caKu());
        assertTrue("no embedded certificate", Revocation.ocspResponderOk(resp(null, p), ca));
        assertTrue("the issuer itself", Revocation.ocspResponderOk(resp(ca, p), ca));
        assertTrue("the issuer re-issued (same subject + key)", Revocation.ocspResponderOk(resp(reissuedCa, p), ca));
        assertTrue("delegated: EKU + nocheck, valid at producedAt", Revocation.ocspResponderOk(resp(good, p), ca));
        assertFalse("without id-kp-OCSPSigning", Revocation.ocspResponderOk(resp(noEku, p), ca));
        assertFalse("without id-pkix-ocsp-nocheck", Revocation.ocspResponderOk(resp(noCheck, p), ca));
        assertFalse("expired before producedAt", Revocation.ocspResponderOk(resp(expired, p), ca));
        assertFalse("issued by another CA", Revocation.ocspResponderOk(resp(otherCa, p), ca));
        assertFalse("producedAt before notBefore", Revocation.ocspResponderOk(resp(good, "2025-12-31T23:59:59Z"), ca));
        assertFalse("no producedAt", Revocation.ocspResponderOk(resp(good, null), ca));
    }

    @Test
    public void revocationMergeAndBenignTsaRule() {
        Evaluate.CertStatus st = new Evaluate.CertStatus(false, false, null);
        st.addRevocation(T.plusSeconds(10), CrlScope.REASON_CESSATION_OF_OPERATION);
        assertTrue(st.issued && st.revoked);
        assertEquals(5, st.reason);
        st.addRevocation(T.plusSeconds(3), CrlScope.REASON_SUPERSEDED);
        assertEquals("earliest time", T.plusSeconds(3), st.revokedAt);
        assertEquals("all benign: the first benign reason stays", 5, st.reason);
        st.addRevocation(T.plusSeconds(20), 0);
        assertEquals("a non-benign reason wins", 0, st.reason);
        st.addRevocation(T.plusSeconds(1), CrlScope.REASON_AFFILIATION_CHANGED);
        assertEquals("and is kept", 0, st.reason);
        assertEquals(T.plusSeconds(1), st.revokedAt);

        Instant gen = T.plusSeconds(1);
        for (int r : new int[] {3, 4, 5}) {
            assertTrue("benign " + r + " after genTime", Revocation.benignTsaRevocation(gen.plusSeconds(2), r, gen));
            assertFalse("benign " + r + " at genTime", Revocation.benignTsaRevocation(gen, r, gen));
            assertFalse("benign " + r + " before genTime", Revocation.benignTsaRevocation(gen.minusSeconds(1), r, gen));
        }
        for (int r : new int[] {0, 1, 2, 6, 8, 9, 10}) assertFalse("reason " + r, Revocation.benignTsaRevocation(gen.plusSeconds(2), r, gen));
    }

    private static byte[] ocsp(Cert c, String status, String revokedAt, int reason) {
        return V16Pki.ocsp(c, ca, status, revokedAt, reason, "20261014030000Z", "20261021040000Z", "20261014030000Z", caKey.getPrivate(), null);
    }

    @Test
    public void dssStatusMergesReasons() {
        Evaluate.Memo memo = new Evaluate.Memo();
        // OCSP cessationOfOperation + CRL entry without reasonCode, both after genTime → merged reason unspecified.
        byte[] o = ocsp(tsa, "revoked", "20261014040003Z", 5);
        byte[] c = crl(List.of(V16Pki.entry(104, "261014040003Z")));
        Extract.RawDss dss = new Extract.RawDss(List.of(), List.of(o), List.of(c));
        Evaluate.CertStatus st = new Evaluate.DssStatus(dss, NOW, memo).certStatus(tsa, ca, T.plusSeconds(1));
        assertTrue(st.revoked);
        assertEquals(0, st.reason);
        assertFalse(Revocation.benignTsaRevocation(st.revokedAt, st.reason, T.plusSeconds(1)));
        // OCSP alone: benign.
        st = new Evaluate.DssStatus(new Extract.RawDss(List.of(), List.of(o), List.of()), NOW, memo).certStatus(tsa, ca, T.plusSeconds(1));
        assertEquals(5, st.reason);
        assertTrue(Revocation.benignTsaRevocation(st.revokedAt, st.reason, T.plusSeconds(1)));
        // A partial (delta) CRL is revocation evidence only, never good.
        byte[] delta = crl(List.of(), V16Pki.ext("2.5.29.27", true, Der.integer(1)));
        st = new Evaluate.DssStatus(new Extract.RawDss(List.of(), List.of(), List.of(delta)), NOW, memo).certStatus(leaf, ca, T);
        assertFalse(st.issued);
        byte[] deltaListed = crl(List.of(V16Pki.entry(100, "261014020000Z", V16Pki.reasonCode(1))), V16Pki.ext("2.5.29.27", true, Der.integer(1)));
        st = new Evaluate.DssStatus(new Extract.RawDss(List.of(), List.of(), List.of(deltaListed)), NOW, memo).certStatus(leaf, ca, T);
        assertTrue(st.revoked);
        assertEquals(1, st.reason);
    }

    @Test
    public void tsaLtvCoverage() {
        Evaluate.Memo memo = new Evaluate.Memo();
        Instant gen = T.plusSeconds(1);
        List<Cert> signer = List.of(leaf, ca);
        List<Cert> tsaChain = List.of(tsa, ca);
        byte[] leafGood = ocsp(leaf, "good", null, -1);
        for (int r : new int[] {3, 4, 5}) {
            Extract.RawDss dss = new Extract.RawDss(List.of(), List.of(leafGood, ocsp(tsa, "revoked", "20261014040003Z", r)), List.of());
            PdfReport.LtvInfo ltv = Evaluate.ltvCoverage(dss, gen, NOW, List.of(signer, tsaChain), memo);
            assertTrue("benign " + r + " covers the TSA", ltv.complete);
        }
        Extract.RawDss bad = new Extract.RawDss(List.of(), List.of(leafGood, ocsp(tsa, "revoked", "20261014040003Z", 1)), List.of());
        PdfReport.LtvInfo ltv = Evaluate.ltvCoverage(bad, gen, NOW, List.of(signer, tsaChain), memo);
        assertFalse("keyCompromise does not", ltv.complete);
        assertEquals(List.of("TEST ONLY TSA"), ltv.missing);
        // The rule is the TSA's only: the signer revoked (benign reason) is never coverage.
        Extract.RawDss signerRevoked = new Extract.RawDss(List.of(), List.of(ocsp(leaf, "revoked", "20261014040003Z", 5), ocsp(tsa, "good", null, -1)),
            List.of());
        assertFalse(Evaluate.ltvCoverage(signerRevoked, gen, NOW, List.of(signer, tsaChain), memo).complete);
        // CRL: a benign entry after genTime covers the TSA.
        Extract.RawDss crlOnly = new Extract.RawDss(List.of(), List.of(leafGood), List.of(crl(List.of(V16Pki.entry(104, "261014040003Z",
            V16Pki.reasonCode(4))))));
        assertTrue(Evaluate.ltvCoverage(crlOnly, gen, NOW, List.of(signer, tsaChain), memo).complete);
    }

    @Test
    public void onlineUnknownIsNoAnswer() throws IOException {
        Map<String, byte[]> http = new HashMap<>();
        mn.eidmongolia.eid.pades.EidPadesTransport t = (method, url, ct, body) -> {
            byte[] b = http.get(method + " " + url);
            if (b == null) throw new IOException(url + ": HTTP 404");
            return b;
        };
        // 1st responder unknown, 2nd good → good.
        http.put("POST http://ocsp.pki.test/1", ocsp(leaf, "unknown", null, -1));
        http.put("POST http://ocsp.pki.test/2", ocsp(leaf, "good", null, -1));
        Evaluate.CertStatus st = new Evaluate.OnlineStatus(new Fetch(t), null, NOW).certStatus(leaf, ca, NOW);
        assertTrue(st.issued && !st.revoked);
        // Both unknown, the CDP CRL clean → good from the CRL.
        http.put("POST http://ocsp.pki.test/2", ocsp(leaf, "unknown", null, -1));
        http.put("GET " + URI, crl(List.of()));
        st = new Evaluate.OnlineStatus(new Fetch(t), null, NOW).certStatus(leaf, ca, NOW);
        assertTrue(st.issued && !st.revoked);
        // Both unknown, no CRL → the DSS (fallback) decides.
        http.remove("GET " + URI);
        Extract.RawDss dss = new Extract.RawDss(List.of(), List.of(ocsp(leaf, "revoked", "20261014020000Z", 1)), List.of());
        st = new Evaluate.OnlineStatus(new Fetch(t), new Evaluate.DssStatus(dss, NOW, new Evaluate.Memo()), NOW).certStatus(leaf, ca, T);
        assertTrue(st.revoked);
        // Nothing anywhere → not issued (revocation_unavailable), never "unknown = good".
        st = new Evaluate.OnlineStatus(new Fetch(t), null, NOW).certStatus(leaf, ca, NOW);
        assertFalse(st.issued);
        // Online revoked with a benign reason still takes the DSS's compromise-type evidence.
        http.put("POST http://ocsp.pki.test/1", ocsp(leaf, "revoked", "20261014040003Z", 5));
        Extract.RawDss dssCompromise = new Extract.RawDss(List.of(), List.of(), List.of(crl(List.of(V16Pki.entry(100, "261014040005Z")))));
        st = new Evaluate.OnlineStatus(new Fetch(t), new Evaluate.DssStatus(dssCompromise, NOW, new Evaluate.Memo()), NOW).certStatus(leaf, ca, T);
        assertTrue(st.revoked);
        assertEquals("merged: unspecified", 0, st.reason);
        assertEquals(Instant.parse("2026-10-14T04:00:03Z"), st.revokedAt);
    }

    @Test
    public void onlineAndDssTsaMerge() throws IOException {
        Map<String, byte[]> http = new HashMap<>();
        mn.eidmongolia.eid.pades.EidPadesTransport t = (method, url, ct, body) -> {
            byte[] b = http.get(method + " " + url);
            if (b == null) throw new IOException(url + ": HTTP 404");
            return b;
        };
        Instant gen = T.plusSeconds(1);
        // Online cessationOfOperation (benign) + DSS OCSP keyCompromise → merged keyCompromise: the timestamp is not trusted.
        http.put("POST http://ocsp.pki.test/1", ocsp(leaf, "revoked", "20261014040003Z", 5));
        Extract.RawDss keyCompromise = new Extract.RawDss(List.of(), List.of(ocsp(leaf, "revoked", "20261014040009Z", 1)), List.of());
        Evaluate.CertStatus st = new Evaluate.OnlineStatus(new Fetch(t), new Evaluate.DssStatus(keyCompromise, NOW, new Evaluate.Memo()), NOW)
            .certStatus(leaf, ca, gen);
        assertTrue(st.revoked);
        assertEquals(1, st.reason);
        assertEquals("earliest time kept", Instant.parse("2026-10-14T04:00:03Z"), st.revokedAt);
        assertFalse(Revocation.benignTsaRevocation(st.revokedAt, st.reason, gen));
        // The reverse: online keyCompromise is final (the DSS is not consulted); a benign DSS entry cannot soften it.
        http.put("POST http://ocsp.pki.test/1", ocsp(leaf, "revoked", "20261014040003Z", 1));
        Extract.RawDss benign = new Extract.RawDss(List.of(), List.of(ocsp(leaf, "revoked", "20261014040002Z", 4)), List.of());
        st = new Evaluate.OnlineStatus(new Fetch(t), new Evaluate.DssStatus(benign, NOW, new Evaluate.Memo()), NOW).certStatus(leaf, ca, gen);
        assertEquals(1, st.reason);
        assertEquals(Instant.parse("2026-10-14T04:00:03Z"), st.revokedAt);
        assertFalse(Revocation.benignTsaRevocation(st.revokedAt, st.reason, gen));
        // Online benign + DSS benign → benign, the earliest time: the timestamp stays trusted.
        http.put("POST http://ocsp.pki.test/1", ocsp(leaf, "revoked", "20261014040005Z", 5));
        st = new Evaluate.OnlineStatus(new Fetch(t), new Evaluate.DssStatus(benign, NOW, new Evaluate.Memo()), NOW).certStatus(leaf, ca, gen);
        assertEquals(5, st.reason);
        assertEquals(Instant.parse("2026-10-14T04:00:02Z"), st.revokedAt);
        assertTrue(Revocation.benignTsaRevocation(st.revokedAt, st.reason, gen));
    }

    @Test
    public void ocspWithTwoCertificatesUsesTheFirst() {
        java.security.KeyPair rk = V16Pki.ec();
        Cert responder = V16Pki.cert("TEST ONLY responder", "TEST ONLY CA", rk, caKey.getPrivate(), 210, NB, "300101000000Z", V16Pki.leafKu(),
            V16Pki.ekuOcspSigning(), V16Pki.ocspNoCheck());
        byte[] one = V16Pki.ocsp(leaf, ca, "good", null, -1, "20261014030000Z", "20261021040000Z", "20261014030000Z", rk.getPrivate(), responder);
        assertNotNull(Revocation.parseOcsp(one, leaf.serial, ca));
        // The same response with the CA certificate appended to certs (a responder embedding its chain): x/crypto/ocsp
        // (ocsp.go:554-563) accepts it and uses only the first certificate — the delegated responder.
        byte[] two = withSecondCert(one);
        Revocation.OcspResp r = Revocation.parseOcsp(two, leaf.serial, ca);
        assertEquals("good", r.status);
        assertTrue(java.util.Arrays.equals(responder.raw, r.certificate.raw));
        assertTrue(Revocation.ocspResponderOk(r, ca));
        // the LTV collector's parser too
        mn.eidmongolia.eid.internal.Ocsp.Response lr = mn.eidmongolia.eid.internal.Ocsp.parseForCert(two, leaf, ca);
        assertTrue(java.util.Arrays.equals(responder.raw, lr.certificate.raw));
    }

    /** [der] (an OCSPResponse whose BasicOCSPResponse has [0] certs) with [ca] appended to the certs. */
    private static byte[] withSecondCert(byte[] der) {
        Der.Tlv top = Der.parse(der);
        Der.Tlv rb = top.child(1).child(0);
        Der.Tlv basic = Der.parse(rb.child(1).value());
        List<Der.Tlv> b = basic.children();
        byte[] certs = Der.tlv(Der.ctx(0), Der.seq(b.get(3).child(0).child(0).encoded(), ca.raw));
        byte[] nb = Der.seq(b.get(0).encoded(), b.get(1).encoded(), b.get(2).encoded(), certs);
        return Der.seq(top.child(0).encoded(), Der.tlv(Der.ctx(0), Der.seq(rb.child(0).encoded(), Der.octets(nb))));
    }

    @Test
    public void crlExtensionsNonMinimalLength() {
        // An entry extension whose SEQUENCE length is in long form below 128 (82 00 0a): Go cryptobyte rejects the CRL.
        byte[] ext = V16Pki.reasonCode(1);
        byte[] longForm = Der.concat(new byte[] {0x30, (byte) 0x81, (byte) (ext.length - 2)}, java.util.Arrays.copyOfRange(ext, 2, ext.length));
        byte[] good = crl(List.of(V16Pki.entry(100, THIS, ext)));
        byte[] bad = crl(List.of(Der.seq(Der.integer(java.math.BigInteger.valueOf(100)), V16Pki.utc(THIS), Der.seq(longForm))));
        assertNotNull(Revocation.parseCrl(good));
        assertNull(Revocation.parseCrl(bad));
    }

    @Test
    public void extensionScopeWithoutExtensions() {
        // The writer side (Complete's LTV collection) shares the scope rule: internal CrlScope via pades.Crl.
        List<CrlScope.Ext> exts = new ArrayList<>();
        assertEquals(CrlScope.COMPLETE, CrlScope.extensionScope(exts, List.of(), leaf));
    }
}
