package mn.eidmongolia.eid.pades;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import mn.eidmongolia.eid.pades.validate.Engine;
import org.junit.Test;

/**
 * The PAdES writer's reader on the shared hybrid-xref fixtures (ca-eidmongolia-mn docs/specs/hybrid-xref.md, README.md
 * in src/test/resources/hybrid-xref): it takes its xref from the validator (Engine.xref), so it opens 01, 02, 04, 07, 24
 * (and 28, whose object 5 then does not read) and refuses every other file before signing. 21 (/Encrypt only in an older
 * section) is refused at open here, where the mobile readers open it flagged encrypted — the signer refuses it either
 * way, as PDF_ENCRYPTED through the /Encrypt scan.
 */
public class HybridXrefReaderTest {
    private static final Date NOW = new Date(1_764_590_400_000L);

    private static byte[] fixture(String name) {
        try (InputStream s = HybridXrefReaderTest.class.getResourceAsStream("/hybrid-xref/" + name)) {
            if (s == null) throw new IllegalStateException("missing fixture " + name);
            return s.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** README outcome per fixture for this reader: true = opens. */
    private static Map<String, Boolean> outcomes() {
        Map<String, Boolean> m = new LinkedHashMap<>();
        m.put("01-hybrid-base.pdf", true);
        m.put("02-hybrid-signed-mobile.pdf", true);
        m.put("03-hybrid-conflict.pdf", false);
        m.put("04-hybrid-same-entry.pdf", true);
        m.put("05-hybrid-xrefstm-out-of-range.pdf", false);
        m.put("06-hybrid-xrefstm-not-xref.pdf", false);
        m.put("07-hybrid-later-modifies.pdf", true);
        m.put("08-hybrid-later-xrefstm-into-signed.pdf", false);
        m.put("09-hybrid-stream-free-hides-older.pdf", false);
        m.put("10-hybrid-stm-beyond-size.pdf", false);
        m.put("11-hybrid-stm-prev.pdf", false);
        m.put("12-hybrid-stm-root.pdf", false);
        m.put("13-hybrid-xrefstm-alias.pdf", false);
        m.put("14-hybrid-stm-container-beyond-size.pdf", false);
        m.put("15-hybrid-stm-gen-overflow.pdf", false);
        m.put("16-hybrid-stm-duplicate-row.pdf", false);
        m.put("17-hybrid-table-duplicate-row.pdf", false);
        m.put("18-plain-inuse-beyond-size.pdf", false);
        m.put("19-hybrid-same-section-free.pdf", false);
        m.put("20-hybrid-stm-size-above-trailer.pdf", false);
        m.put("21-plain-encrypt-older-section.pdf", false);
        m.put("22-plain-startxref-outside-1024.pdf", false);
        m.put("23-plain-junk-after-eof.pdf", false);
        m.put("24-plain-valid.pdf", true);
        m.put("25-plain-obj0-in-use.pdf", false);
        m.put("26-hybrid-stm-obj0-type1.pdf", false);
        m.put("27-plain-subsection-1-free.pdf", false);
        m.put("28-hybrid-objstm-gen1.pdf", true);
        m.put("29-hybrid-stm-indirect-length.pdf", false);
        m.put("30-plain-size-real.pdf", false);
        m.put("31-hybrid-stm-predictor-colors2-bpc16.pdf", false);
        return m;
    }

    private static boolean readerOpens(byte[] doc) {
        try {
            PdfReader.open(doc);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Test
    public void readerOpensExactlyTheReadmeFiles() {
        for (Map.Entry<String, Boolean> e : outcomes().entrySet()) {
            assertEquals(e.getKey(), e.getValue(), readerOpens(fixture(e.getKey())));
        }
        // 21: the signer's /Encrypt scan still reports it (PDF_ENCRYPTED before any other check).
        assertTrue(Structure.hasEncryptRef(fixture("21-plain-encrypt-older-section.pdf")));
    }

    /** 28: the container ObjStm 6 has generation 1 — object 5 does not read as the font (R8). */
    @Test
    public void objectStreamGenerationOne() {
        PdfReader r = PdfReader.open(fixture("28-hybrid-objstm-gen1.pdf"));
        boolean font;
        try {
            PdfDict d = r.obj(new PdfRef(5, 0)).dict();
            font = d != null && "Helvetica".equals(d.get("BaseFont").name());
        } catch (RuntimeException e) {
            font = false;
        }
        assertFalse(font);
    }

    /** R3: object 5 is free in the older table, absent from the hybrid one, in ObjStm 6 per its stream — the Helvetica font. */
    @Test
    public void mergeReadsTheStreamRow() {
        for (String name : List.of("01-hybrid-base.pdf", "02-hybrid-signed-mobile.pdf", "04-hybrid-same-entry.pdf")) {
            PdfReader r = PdfReader.open(fixture(name));
            PdfReader.XrefEntry e = r.xref.get(5);
            assertTrue(name, e.compressed);
            assertEquals(name, 6, e.stream);
            assertEquals(name, 0, e.index);
            assertEquals(name, "Helvetica", r.obj(new PdfRef(5, 0)).dict().get("BaseFont").name());
            assertFalse(name, r.xrefIsStream);
        }
    }

    /** R6: on the hybrid base this SDK writes a classic section with /Prev and no /XRefStm, and the result opens. */
    @Test
    public void signatureRevisionOnHybridBase() throws Exception {
        byte[] base = fixture("01-hybrid-base.pdf");
        SignatureRevision.Prepared p = SignatureRevision.prepare(base, NOW, "A B", "", null);
        Engine.xref(p.pdf); // the validator's xref of the signed output opens
        assertTrue(Arrays.equals(base, Arrays.copyOf(p.pdf, base.length)));
        String added = new String(p.pdf, base.length, p.pdf.length - base.length, StandardCharsets.ISO_8859_1);
        assertFalse(added.contains("/XRefStm"));
        assertTrue(added.contains("/Prev " + PdfReader.open(base).startXref + " "));
        PdfReader r = PdfReader.open(p.pdf);
        assertFalse(r.xrefIsStream);
        assertTrue(r.startXref > base.length);
        assertEquals("xref", new String(p.pdf, r.startXref, 4, StandardCharsets.ISO_8859_1));
        assertEquals("Helvetica", r.obj(new PdfRef(5, 0)).dict().get("BaseFont").name());
        assertTrue(r.maxObjectId() >= 10); // new ids at /Size 10 and above
    }

    /** Files the validator rejects are refused before a signature revision is written (PDF_INVALID). */
    @Test
    public void refusesWhatTheValidatorRejects() throws Exception {
        for (Map.Entry<String, Boolean> e : outcomes().entrySet()) {
            if (e.getValue()) continue;
            try {
                SignatureRevision.prepare(fixture(e.getKey()), NOW, "A B", "", null);
                fail(e.getKey() + ": prepared");
            } catch (PdfException expected) {
                // ok
            }
        }
    }
}
