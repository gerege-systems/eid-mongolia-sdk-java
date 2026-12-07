package mn.eidmongolia.eid.pades.validate;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import mn.eidmongolia.eid.pades.validate.PdfObjects.PName;
import mn.eidmongolia.eid.pades.validate.PdfObjects.PRef;
import mn.eidmongolia.eid.pades.validate.PdfObjects.PdfBudget;
import mn.eidmongolia.eid.pades.validate.PdfObjects.XrefEnt;
import org.junit.Test;

/**
 * Hybrid-reference PDFs (classic trailer + /XRefStm, ISO 32000-1 §7.5.8.4): ca-eidmongolia-mn docs/specs/hybrid-xref.md
 * and its shared fixtures (src/test/resources/hybrid-xref, byte-identical; README.md lists the expected outcomes; Go
 * reference: server/internal/validate/hybrid_xref_test.go).
 */
public class HybridXrefTest {
    static final int BASE_END = 805; // 01-hybrid-base.pdf length = base of 02's signature revision
    static final int SIGNED_END = 1537; // 02-hybrid-signed-mobile.pdf length = its ByteRange end

    /** SHA-256 of every fixture as in the reference commit (src/test/resources/hybrid-xref/SOURCE). */
    static final Map<String, String> SHA256 = new LinkedHashMap<>();

    static {
        SHA256.put("01-hybrid-base.pdf", "c9c0fbdbbad26fa822601eb8c08c970edba576df99aad36edceb489e0e9b6c49");
        SHA256.put("02-hybrid-signed-mobile.pdf", "f21f8c888a22958d78d0dd8a8b109d2c6b81b62b2a59e3369c4b68078359c8c8");
        SHA256.put("03-hybrid-conflict.pdf", "367b3ae4580c08fd64c5d93659cf742cadc1c7fc8e4a5358582973fd3566ad04");
        SHA256.put("04-hybrid-same-entry.pdf", "e0e9d87d01370a0b1f79918f55bc27bc8330879c131cec809dec55f183ec761b");
        SHA256.put("05-hybrid-xrefstm-out-of-range.pdf", "16fc72f8442ed33bef6ccd490dba0cfbdf958d9744eee18dfdd828d2c85544bc");
        SHA256.put("06-hybrid-xrefstm-not-xref.pdf", "ae8734087a9fe9bdade064ac097da3415686a82a2cc5e388c07f47293dc18e13");
        SHA256.put("07-hybrid-later-modifies.pdf", "1cb47c27a52cd6a1bcb3855e5a73ab6db765ac28fadc73ea999df7b09070ae4c");
        SHA256.put("08-hybrid-later-xrefstm-into-signed.pdf", "b05c35cce74be84131b824da1fb7576a3f752dfd3e4029ca63b4200b7aad5c58");
        SHA256.put("09-hybrid-stream-free-hides-older.pdf", "be66b38659b5bd7fb8e13b53296cdc2b60be74cbfdbe83841ede9da80b1f2e53");
    }

    static byte[] fixture(String name) {
        try (InputStream s = HybridXrefTest.class.getResourceAsStream("/hybrid-xref/" + name)) {
            if (s == null) throw new IllegalStateException("missing fixture " + name);
            return s.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static PdfView open(String name) {
        byte[] b = fixture(name);
        return PdfView.open(b, b.length, new PdfBudget());
    }

    @Test
    public void fixturesAreTheReferenceBytes() throws Exception {
        for (Map.Entry<String, String> e : SHA256.entrySet()) {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(fixture(e.getKey()));
            StringBuilder sb = new StringBuilder();
            for (byte x : d) sb.append(String.format("%02x", x));
            assertEquals(e.getKey(), e.getValue(), sb.toString());
        }
        assertEquals(BASE_END, fixture("01-hybrid-base.pdf").length);
        assertEquals(SIGNED_END, fixture("02-hybrid-signed-mobile.pdf").length);
    }

    /** 01, 02, 04: open; object 5 (listed only in the /XRefStm stream, inside ObjStm 6) is the Helvetica font (R1, R3). */
    @Test
    public void opens() {
        for (String name : List.of("01-hybrid-base.pdf", "02-hybrid-signed-mobile.pdf", "04-hybrid-same-entry.pdf")) {
            PdfView v = open(name);
            XrefEnt e = v.xref.get(5);
            assertEquals(name, PdfObjects.ENT_COMP, e.kind);
            assertEquals(name, 6, e.off);
            Object o = v.deref(new PRef(5, 0));
            assertTrue(name, PdfObjects.isDict(o));
            assertTrue(name, PdfObjects.ifaceEq(PdfObjects.dict(o).get("BaseFont"), new PName("Helvetica")));
        }
    }

    /** 03 (R2), 05 and 06 (R1), 09 (R4): the view does not open (syntax). */
    @Test
    public void rejects() {
        for (String name : List.of("03-hybrid-conflict.pdf", "05-hybrid-xrefstm-out-of-range.pdf", "06-hybrid-xrefstm-not-xref.pdf",
            "09-hybrid-stream-free-hides-older.pdf")) {
            try {
                open(name);
                fail(name + ": opened");
            } catch (PdfObjError e) {
                assertEquals(name, PdfObjError.syntax().getMessage(), e.getMessage());
            }
        }
    }

    private static final PadesSupport NO_SUPPORT = new PadesSupport() {
        @Override
        public boolean structureOk(byte[] doc) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<byte[]> appearanceObjects(int w, int h, int rotate, String name, String role, String lang, String date,
            String url, boolean seal, int[] ids) {
            throw new UnsupportedOperationException();
        }

        @Override
        public byte[] visibleWidget(String fieldName, long[] rect, int pageId, int pageGen, int sigId, int formId) {
            throw new UnsupportedOperationException();
        }
    };

    /** Go knownSignatures: every in-use /Type /Sig (or untyped) dict with /Contents and /ByteRange. */
    private static Map<Integer, long[]> known(byte[] doc) {
        Map<Integer, long[]> out = new HashMap<>();
        PdfView v;
        try {
            v = PdfView.open(doc, doc.length, new PdfBudget());
        } catch (PdfObjError e) {
            return out;
        }
        for (Map.Entry<Integer, XrefEnt> e : v.xref.entrySet()) {
            if (!PdfObjects.inUse(e.getValue())) continue;
            Object o;
            try {
                o = v.get(e.getKey());
            } catch (PdfObjError err) {
                continue;
            }
            if (!PdfObjects.isDict(o)) continue;
            Map<String, Object> d = PdfObjects.dict(o);
            Object t = d.get("Type");
            if (d.get("Contents") == null || !PdfObjects.isArr(d.get("ByteRange"))
                || (t != null && !PdfObjects.ifaceEq(t, new PName("Sig")))) {
                continue;
            }
            List<Object> br = PdfObjects.arr(d.get("ByteRange"));
            long[] r = new long[br.size()];
            for (int i = 0; i < r.length; i++) r[i] = PdfObjects.isInt(br.get(i)) ? (Long) br.get(i) : 0;
            out.put(e.getKey(), r);
        }
        return out;
    }

    /** Go bothProfiles.later: the broad profile's result; the own profile never accepts more than broad. */
    private static LaterChanges later(byte[] doc, long end) {
        Map<Integer, long[]> k = known(doc);
        LaterChanges broad = new Revisions(doc, k, "broad", NO_SUPPORT).later(end);
        LaterChanges own = new Revisions(doc, k, "own", NO_SUPPORT).later(end);
        if (own.signaturesOnly && (!broad.signaturesOnly || own.signatures != broad.signatures || own.visible)) {
            fail("own profile accepted what broad did not");
        }
        return broad;
    }

    /** 02: the mobile signer's classic section on the hybrid base (R6) is a signatures-only change after byte 805. */
    @Test
    public void mobileSignatureOnHybridBase() {
        byte[] doc = fixture("02-hybrid-signed-mobile.pdf");
        Map<Integer, long[]> k = known(doc);
        assertEquals(1, k.size());
        assertEquals(List.of(0L, 942L, 1008L, 529L), List.of(k.get(8)[0], k.get(8)[1], k.get(8)[2], k.get(8)[3]));
        LaterChanges got = later(doc, BASE_END);
        assertTrue(got.signaturesOnly);
        assertEquals(1, got.signatures);
    }

    /** 07, 08: a later hybrid section is a modification relative to byte 1537 (R5; 08 also R1). */
    @Test
    public void laterHybridSections() {
        assertTrue(open("07-hybrid-later-modifies.pdf").sections.get(0).stmStart > SIGNED_END);
        for (String name : List.of("07-hybrid-later-modifies.pdf", "08-hybrid-later-xrefstm-into-signed.pdf")) {
            LaterChanges got = later(fixture(name), SIGNED_END);
            assertFalse(name, got.signaturesOnly);
            assertEquals(name, 0, got.signatures);
            assertFalse(name, got.visible);
        }
    }

    /** The PAdES writer's reader gate (Engine.xrefViewOk) is exactly this view: README outcome per fixture. */
    @Test
    public void xrefViewOkMatchesReadme() {
        Map<String, Boolean> want = new LinkedHashMap<>();
        for (String n : SHA256.keySet()) want.put(n, true);
        for (String n : List.of("03-hybrid-conflict.pdf", "05-hybrid-xrefstm-out-of-range.pdf", "06-hybrid-xrefstm-not-xref.pdf",
            "08-hybrid-later-xrefstm-into-signed.pdf", "09-hybrid-stream-free-hides-older.pdf")) {
            want.put(n, false);
        }
        for (Map.Entry<String, Boolean> e : want.entrySet()) {
            assertEquals(e.getKey(), e.getValue(), Engine.xrefViewOk(fixture(e.getKey())));
        }
    }
}
