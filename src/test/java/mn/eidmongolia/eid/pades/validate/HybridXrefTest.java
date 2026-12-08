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
    static final int BASE_END = 1256; // 01-hybrid-base.pdf length = base of 02's signature revision
    static final int SIGNED_END = 2140; // 02-hybrid-signed-mobile.pdf length = its ByteRange end

    /** SHA-256 of every fixture as in the reference commit (src/test/resources/hybrid-xref/SOURCE). */
    static final Map<String, String> SHA256 = new LinkedHashMap<>();

    static {
        SHA256.put("01-hybrid-base.pdf", "6e868118ddebac010704e6834d47fe9659489d83e58adba6aa12ea63e77eb72a");
        SHA256.put("02-hybrid-signed-mobile.pdf", "2b13411668059875e9353827361a757dad77dde99afe6a59d40fdb1eff63905c");
        SHA256.put("03-hybrid-conflict.pdf", "dcd1fba82e1bec5e72dde913fb7c196baac22a094ff5b1168fd69843e4296bcf");
        SHA256.put("04-hybrid-same-entry.pdf", "3bdb86a359a8336b183e58cb5b8d96120254cbacb6f403b4d4248843dada39ed");
        SHA256.put("05-hybrid-xrefstm-out-of-range.pdf", "476d1a6f0ebe43adc844aaf3677a403e5b09489b9594c56988752962a1f553ea");
        SHA256.put("06-hybrid-xrefstm-not-xref.pdf", "f14a0f0cb7ce0aef38b29c1b1ded10b6f349c5b4ea15fa4930bd3746d3ffaa74");
        SHA256.put("07-hybrid-later-modifies.pdf", "e70fb7a0413b51853f484dceeb92d05d1a0d2508698666e81a51ad2004f0a089");
        SHA256.put("08-hybrid-later-xrefstm-into-signed.pdf", "28bfcb646589cfadbdd4f1ccb2bc58408c8bd1a4a7facc2e49c2b27b7c5f5a4f");
        SHA256.put("09-hybrid-stream-free-hides-older.pdf", "2ae61516bd1ed29b6279a1a94364f0d921cff8d5dedb6d3808c1bb8d3f009175");
        SHA256.put("10-hybrid-stm-beyond-size.pdf", "c2b0510d37c65829cb04d024de912215f5e066b0dcf88233fc70328515f7627d");
        SHA256.put("11-hybrid-stm-prev.pdf", "92e8091353e917b1a4a834bed53aa6c9b23b4b9e7e6bd19e5f26c61b72f3cc72");
        SHA256.put("12-hybrid-stm-root.pdf", "fbe56e0e06327eb9baff63a4419f7572c60758707a8e4a638b7cd025e5f30246");
        SHA256.put("13-hybrid-xrefstm-alias.pdf", "8e822536d388575f690348bb72b2c2029164fcc83519fc86f7765d2609904afe");
        SHA256.put("14-hybrid-stm-container-beyond-size.pdf", "058c8174c25af2010398c3682fe85a0b04a725dcc6af9320b36941385d58e790");
        SHA256.put("15-hybrid-stm-gen-overflow.pdf", "7122bc1422038ea374299b39e7c7a7728d0572c11f089b9421d427a6074ade70");
        SHA256.put("16-hybrid-stm-duplicate-row.pdf", "23faf87e57b5a3e5d0b2ad90d18b2dc3e89b0206c938ad031040d1e1ba9ee1dc");
        SHA256.put("17-hybrid-table-duplicate-row.pdf", "936de97ce1e8867f7fd6e6968bf4e68f8e750f8d0320f80cc16b1cf3ef93e213");
        SHA256.put("18-plain-inuse-beyond-size.pdf", "673b40d06ee0c4285f664853553297f55b5a3f3430163b86a3bfb7686e0fa370");
        SHA256.put("19-hybrid-same-section-free.pdf", "dd36c1fcb0d5eca22c6ee1ae5a376ea036f17e2b491a7c3a396617fce86e48c6");
        SHA256.put("20-hybrid-stm-size-above-trailer.pdf", "1781517104c09aa0456a0456a2fb6c5f88b7e2f1a923cbdee7f30d269412436b");
        SHA256.put("21-plain-encrypt-older-section.pdf", "76586fa0f515acef77ba1c367c0a1b773a85940d5db11623ff665ee949c77bf8");
        SHA256.put("22-plain-startxref-outside-1024.pdf", "fc60299b2a87d98f7ce4a21cb17e5b635d12e1621924decf20e8d55e933bca5c");
        SHA256.put("23-plain-junk-after-eof.pdf", "78860825e4fad1e7c728095719eb284ccb0af7fea5e3414415f6f4c181b1253a");
        SHA256.put("24-plain-valid.pdf", "91e75cdb0e602021089c3c00975c7de3437fb10a929acc5a5ab5e6dbd8159945");
        SHA256.put("25-plain-obj0-in-use.pdf", "d0a6b4cceb88523be912aeb646376799318bbb0f52e2dc12faf9a05f610dadbf");
        SHA256.put("26-hybrid-stm-obj0-type1.pdf", "b1c65980b8c8354f11b0951259937e819a3d87be3aa4deaeb9aee3072dcea004");
        SHA256.put("27-plain-subsection-1-free.pdf", "47d859c0ec96e12eb566fe55719eb3bdaa14e526f2af8fef97272484b539ba66");
        SHA256.put("28-hybrid-objstm-gen1.pdf", "603b415c262d3a2ea78995755dd8f67262be630c625d327f0a4d9d9f06a29e46");
        SHA256.put("29-hybrid-stm-indirect-length.pdf", "fb0a36c9fbbb29b49936fa932f2a8f9f1606e31519dd4d119189efee38d829e6");
        SHA256.put("30-plain-size-real.pdf", "dad81aca7ec9a27b1066fee9a16d2f6d3cec232344ab1a87707f4f32976b536c");
        SHA256.put("31-hybrid-stm-predictor-colors2-bpc16.pdf", "5d7a69495a2faa6c13e821d21fdd98ca51769950e1eaeb55bfacdae173ead4f1");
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

    /** README: the files the validator's view opens; every other fixture is rejected as syntax. */
    static final List<String> OPENS = List.of("01-hybrid-base.pdf", "02-hybrid-signed-mobile.pdf", "04-hybrid-same-entry.pdf",
        "07-hybrid-later-modifies.pdf", "24-plain-valid.pdf", "28-hybrid-objstm-gen1.pdf");

    /** 01, 02, 04: open; object 5 (listed only in the /XRefStm stream, inside ObjStm 6) is the Helvetica font (R1, R3). */
    @Test
    public void opens() {
        for (String name : OPENS) open(name);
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

    /** Every other fixture (R1, R2, R4, R7, R8): the view does not open (syntax). */
    @Test
    public void rejects() {
        for (String name : SHA256.keySet()) {
            if (OPENS.contains(name) || name.startsWith("08-")) continue;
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

    /** 08: the newest section's /XRefStm is the signed base's stream — claimed twice (R1). */
    @Test
    public void streamClaimedTwice() {
        try {
            open("08-hybrid-later-xrefstm-into-signed.pdf");
            fail("08 opened");
        } catch (PdfObjError e) {
            assertEquals(PdfObjError.syntax().getMessage(), e.getMessage());
        }
    }

    /** 02: the mobile signer's classic section on the Word layout (R6) is signatures-only after byte 1256, broad and own. */
    @Test
    public void mobileSignatureOnHybridBase() {
        byte[] doc = fixture("02-hybrid-signed-mobile.pdf");
        Map<Integer, long[]> k = known(doc);
        assertEquals(1, k.size());
        assertEquals(List.of(0L, 1399L, 1465L, 675L), List.of(k.get(10)[0], k.get(10)[1], k.get(10)[2], k.get(10)[3]));
        LaterChanges got = later(doc, BASE_END);
        assertTrue(got.signaturesOnly);
        assertEquals(1, got.signatures);
        LaterChanges own = new Revisions(doc, k, "own", NO_SUPPORT).later(BASE_END);
        assertTrue("own profile", own.signaturesOnly);
        assertEquals(1, own.signatures);
    }

    /** 07, 08: a hybrid section after the signature is a modification relative to byte 2140 in every profile (R5). */
    @Test
    public void laterHybridSections() {
        assertTrue(open("07-hybrid-later-modifies.pdf").sections.get(0).stmStart > SIGNED_END);
        for (String name : List.of("07-hybrid-later-modifies.pdf", "08-hybrid-later-xrefstm-into-signed.pdf")) {
            byte[] doc = fixture(name);
            for (String profile : List.of("broad", "own")) {
                LaterChanges got = new Revisions(doc, known(doc), profile, NO_SUPPORT).later(SIGNED_END);
                assertFalse(name + " " + profile, got.signaturesOnly);
                assertEquals(name + " " + profile, 0, got.signatures);
                assertFalse(name + " " + profile, got.visible);
            }
        }
    }

    /** 28: opens, but object 5 does not read — its ObjStm 6 has generation 1 (R8). */
    @Test
    public void objectStreamGenerationOne() {
        PdfView v = open("28-hybrid-objstm-gen1.pdf");
        try {
            v.deref(new PRef(5, 0));
            fail("object 5 read from an ObjStm with generation 1");
        } catch (PdfObjError expected) {
            // ok
        }
    }

    /** The PAdES writer's reader takes its xref from Engine.xref: the same outcome per fixture. */
    @Test
    public void engineXrefMatchesReadme() {
        for (String n : SHA256.keySet()) {
            boolean ok;
            try {
                Engine.xref(fixture(n));
                ok = true;
            } catch (IllegalArgumentException e) {
                ok = false;
            }
            assertEquals(n, OPENS.contains(n), ok);
        }
    }
}
