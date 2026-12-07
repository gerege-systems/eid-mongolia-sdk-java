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
 * in src/test/resources/hybrid-xref): it opens exactly the files the validator's xref view accepts, so nothing the
 * validator rejects is signable, and its merge (R3) reads object 5 from the /XRefStm stream like the validator.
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

    /** README outcome per fixture at the xref level: true = opens. */
    private static Map<String, Boolean> outcomes() {
        Map<String, Boolean> m = new LinkedHashMap<>();
        m.put("01-hybrid-base.pdf", true);
        m.put("02-hybrid-signed-mobile.pdf", true);
        m.put("03-hybrid-conflict.pdf", false); // R2
        m.put("04-hybrid-same-entry.pdf", true); // R2: identical rows allowed
        m.put("05-hybrid-xrefstm-out-of-range.pdf", false); // R1
        m.put("06-hybrid-xrefstm-not-xref.pdf", false); // R1
        m.put("07-hybrid-later-modifies.pdf", true); // opens; the modification is the revision check's (R5)
        m.put("08-hybrid-later-xrefstm-into-signed.pdf", false); // R1: the stream is the signed base section's
        m.put("09-hybrid-stream-free-hides-older.pdf", false); // R4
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
    public void readerAcceptsExactlyWhatTheValidatorAccepts() {
        for (Map.Entry<String, Boolean> e : outcomes().entrySet()) {
            byte[] doc = fixture(e.getKey());
            assertEquals(e.getKey() + " validator", e.getValue(), Engine.xrefViewOk(doc));
            assertEquals(e.getKey() + " reader", e.getValue(), readerOpens(doc));
        }
    }

    /** R3: object 5 is free in the table, in ObjStm 6 per the /XRefStm stream — the stream's row, the Helvetica font. */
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
        assertTrue(Engine.xrefViewOk(p.pdf));
        assertTrue(Arrays.equals(base, Arrays.copyOf(p.pdf, base.length)));
        String added = new String(p.pdf, base.length, p.pdf.length - base.length, StandardCharsets.ISO_8859_1);
        assertFalse(added.contains("/XRefStm"));
        assertTrue(added.contains("/Prev " + PdfReader.open(base).startXref + " "));
        PdfReader r = PdfReader.open(p.pdf);
        assertFalse(r.xrefIsStream);
        assertTrue(r.startXref > base.length);
        assertEquals("xref", new String(p.pdf, r.startXref, 4, StandardCharsets.ISO_8859_1));
        assertEquals("Helvetica", r.obj(new PdfRef(5, 0)).dict().get("BaseFont").name());
        assertTrue(r.maxObjectId() >= 8); // new ids above the stream-only 5, 6, 7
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
