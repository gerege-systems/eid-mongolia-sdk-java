package mn.eidmongolia.eid.pades;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.Test;

/**
 * PDF reader hardening (Go eid-mongolia-sdk-go PRs 80/81; Swift/Kotlin ParserHardening): /Pages tree walk bound
 * (APPEARANCE_SPEC §1, 1 + 33 × 65 537 nodes), inline page-tree kids, the verify-page scan bound (PLACEMENT_SPEC §1a),
 * object-stream header ids (PRECHECKS #2b), a newer free xref-stream entry hiding an older one, and the occupancy scan
 * inflating a repeated stream once. Same inputs as Go pagetree_test.go / objstm_ids_test.go and the native tests.
 */
public class PageTreeTest {
    private static final String LETTER = "/MediaBox [0 0 612 792]";
    private static final Date NOW = new Date(1_796_126_400_000L);

    private static byte[] latin1(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Go fxPDF: objects 1… in order (String or byte[] bodies), classic xref. */
    private static byte[] fxPdf(List<?> objs) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.writeBytes(latin1("%PDF-1.4\n%âãÏÓ\n"));
        int[] offs = new int[objs.size()];
        for (int i = 0; i < objs.size(); i++) {
            offs[i] = b.size();
            b.writeBytes(latin1((i + 1) + " 0 obj\n"));
            Object o = objs.get(i);
            b.writeBytes(o instanceof byte[] ? (byte[]) o : latin1((String) o));
            b.writeBytes(latin1("\nendobj\n"));
        }
        int x = b.size();
        StringBuilder sb = new StringBuilder("xref\n0 " + (objs.size() + 1) + "\n0000000000 65535 f \n");
        for (int o : offs) sb.append(String.format(Locale.ROOT, "%010d 00000 n \n", o));
        sb.append("trailer\n<< /Size ").append(objs.size() + 1).append(" /Root 1 0 R >>\nstartxref\n").append(x).append("\n%%EOF\n");
        b.writeBytes(latin1(sb.toString()));
        return b.toByteArray();
    }

    /** Go pageTreePDF — Catalog (1) + the given objects from 2 on (2 = the /Pages root). */
    private static byte[] pageTree(String... objs) {
        List<Object> all = new ArrayList<>();
        all.add("<< /Type /Catalog /Pages 2 0 R >>");
        all.addAll(Arrays.asList(objs));
        return fxPdf(all);
    }

    /** Go chainPDF — /Pages nodes 2…levels+1, node k listing node k+1 twice; the last lists leaf twice. */
    private static byte[] chain(int levels, String leaf) {
        List<String> objs = new ArrayList<>();
        for (int k = 2; k <= levels + 1; k++) objs.add("<< /Type /Pages /Kids [" + (k + 1) + " 0 R " + (k + 1) + " 0 R] /Count 2 >>");
        objs.add(leaf);
        return pageTree(objs.toArray(new String[0]));
    }

    private static String refs(int id, int n) {
        return String.join(" ", Collections.nCopies(n, id + " 0 R"));
    }

    /** Pages of the document's /Pages tree (Go pageList) with the walk's budget. */
    private static int count(byte[] doc, Appearance.PageTreeBudget budget) {
        Incremental inc = new Incremental(doc);
        return Appearance.pageList(inc.reader, inc.root().get("Pages"), budget).size();
    }

    private static int count(byte[] doc) {
        return count(doc, new Appearance.PageTreeBudget());
    }

    private interface Call {
        void run() throws Exception;
    }

    /** f fails with a PdfException (PDF_INVALID, not an AppearanceException / REQUEST_INVALID) whose message contains want. */
    private static void rejects(String name, String want, Call f) throws Exception {
        try {
            f.run();
            fail(name + ": no error");
        } catch (PdfException e) {
            assertTrue(name + ": " + e.getMessage(), e.getMessage().contains(want));
        }
    }

    private static final String TREE_BOUND = "/Pages tree has more than 2162722 nodes";

    private static final byte[] SELF_KID = pageTree("<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>");

    private static Appearance.Visible vis() {
        return new Appearance.Visible(1, 1000, 1000, 22000, 6400, "A B", "", "mn", "2026-12-01 20:00 (+08)", "", false, false);
    }

    @Test(timeout = 300_000)
    public void walkBoundedSelfKidCycleWideDag() throws Exception {
        assertEquals(1 + 33 * 65_537, Appearance.PageTreeBudget.MAX_NODES);
        byte[] cycle = pageTree("<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", "<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>");
        // 40 levels × 2 = 2^40 paths to an empty /Pages node, no page anywhere: no page limit ends it.
        byte[] wideDag = chain(40, "<< /Type /Pages /Kids [] /Count 0 >>");
        for (byte[] doc : new byte[][] {SELF_KID, cycle, wideDag}) {
            Appearance.PageTreeBudget budget = new Appearance.PageTreeBudget();
            rejects("pageList", TREE_BOUND, () -> count(doc, budget));
            assertEquals("nodes entered", Appearance.PageTreeBudget.MAX_NODES + 1, budget.visits());
        }
    }

    @Test(timeout = 300_000)
    public void everyWalkerSharesTheBound() throws Exception {
        rejects("defaultStampPage", TREE_BOUND, () -> Appearance.defaultStampPage(SELF_KID, ""));
        rejects("suggest", TREE_BOUND, () -> Appearance.suggest(SELF_KID, "", 1, 1000, 1000, 10000, 5000, false));
        Incremental inc = new Incremental(SELF_KID);
        PdfRef owner = inc.reader.trailer.get("Root").ref();
        rejects("nthPage", TREE_BOUND, () -> Appearance.nthPage(inc.reader, inc.root().get("Pages"), owner, 1));
        Appearance.PageTreeBudget budget = new Appearance.PageTreeBudget();
        rejects("firstPage", TREE_BOUND, () -> SignatureRevision.firstPage(inc.reader, inc.root().get("Pages"), owner, 0, budget));
        assertEquals("nodes entered", Appearance.PageTreeBudget.MAX_NODES + 1, budget.visits());
        rejects("prepare", TREE_BOUND, () -> SignatureRevision.prepare(SELF_KID, NOW, "A B", "", null));
        rejects("prepare visible", TREE_BOUND, () -> SignatureRevision.prepare(SELF_KID, NOW, "A B", "", vis()));
        try {
            EidPades.suggestPlacement(SELF_KID, new SignatureAppearance(10, 10, 220, 64));
            fail("suggestPlacement: no error");
        } catch (EidPadesException e) {
            assertEquals("PDF_INVALID", e.code());
        }
    }

    @Test(timeout = 300_000)
    public void treesWithinTheBoundUnchanged() {
        String page = "<< /Type /Page /Parent 2 0 R " + LETTER + " >>";
        // The same /Page listed twice is two pages (counted twice, not deduplicated).
        assertEquals(2, count(pageTree("<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", page)));
        // A cycle that does not branch stops at depth 32: the page is counted once per depth 1…32.
        assertEquals(32, count(pageTree("<< /Type /Pages /Kids [3 0 R 2 0 R] /Count 2 >>", page)));
        // 2^17 listings of one page: the walk stops at the page limit (65 537) inside the bound.
        assertEquals((1 << 16) + 1, count(chain(17, page)));
        // /Kids given as an indirect reference to an array.
        assertEquals(1, count(pageTree("<< /Type /Pages /Kids 4 0 R /Count 1 >>", page, "[3 0 R]")));
    }

    /** MAX_NODES exactly entered passes; one node more fails. Root → 33 × node 3 → 65 536 × empty node 4. */
    @Test(timeout = 300_000)
    public void exactNodeBoundary() throws Exception {
        String mid = "<< /Type /Pages /Kids [" + refs(4, 1 << 16) + "] >>";
        String empty = "<< /Type /Pages /Kids [] >>";
        Appearance.PageTreeBudget budget = new Appearance.PageTreeBudget();
        assertEquals(0, count(pageTree("<< /Type /Pages /Kids [" + refs(3, 33) + "] >>", mid, empty), budget));
        assertEquals(Appearance.PageTreeBudget.MAX_NODES, budget.visits());
        rejects("MAX_NODES + 1", TREE_BOUND, () -> count(pageTree("<< /Type /Pages /Kids [" + refs(3, 33) + " 4 0 R] >>", mid, empty)));
    }

    /** The verify-page scan reads at most MAX_VERIFY_SCAN_ANNOTS /Annots entries (Go maxVerifyScanAnnots); exactly met passes, one more fails. */
    @Test(timeout = 300_000)
    public void verifyScanBound() throws Exception {
        String uri = "https://ca.eidmongolia.mn/verify/8c9d0e1f-2a3b-4c4d-8e5f-6a7b8c9d0e1f";
        int first = Appearance.MAX_VERIFY_SCAN_ANNOTS - 13 * Appearance.MAX_VERIFY_ANNOTS;
        assertArrayEquals(new int[] {14, 14}, Appearance.defaultStampPage(verifyDoc(uri, first), uri));
        rejects("MAX_VERIFY_SCAN_ANNOTS + 1", "annotations", () -> Appearance.defaultStampPage(verifyDoc(uri, first + 1), uri));
    }

    /** 2 Pages, 3 page 1, 4…16 pages 2…14, 17 = 10 000 entries, 18 = page 1's entries, 19 text, 20 link. */
    private static byte[] verifyDoc(String uri, int firstAnnots) {
        List<String> objs = new ArrayList<>();
        StringBuilder kids = new StringBuilder();
        for (int i = 3; i <= 16; i++) kids.append(i).append(" 0 R ");
        objs.add("<< /Type /Pages /Kids [" + kids + "] /Count 14 >>");
        objs.add("<< /Type /Page /Parent 2 0 R " + LETTER + " /Annots 18 0 R >>");
        for (int i = 4; i <= 16; i++) objs.add("<< /Type /Page /Parent 2 0 R " + LETTER + " /Annots 17 0 R >>");
        objs.add("[" + refs(19, Appearance.MAX_VERIFY_ANNOTS - 1) + " 20 0 R]");
        objs.add("[" + refs(19, firstAnnots - 1) + " 20 0 R]");
        objs.add("<< /Type /Annot /Subtype /Text >>");
        objs.add("<< /Type /Annot /Subtype /Link /A << /S /URI /URI (" + uri + ") >> >>");
        return pageTree(objs.toArray(new String[0]));
    }

    /** Like Go, a direct (inline) /Page or /Pages kid reached by a walk is a PDF error (ISO 32000-1 §7.7.3.2); other direct kids are skipped. */
    @Test
    public void inlineKidsRejected() throws Exception {
        String page = "<< /Type /Page /Parent 2 0 R " + LETTER + " >>";
        for (byte[] doc : new byte[][] {
            pageTree("<< /Type /Pages /Kids [<< /Type /Pages /Kids [3 0 R] >>] /Count 1 >>", page),
            pageTree("<< /Type /Pages /Kids [<< /Type /Page " + LETTER + " >> 3 0 R] /Count 2 >>", page),
        }) {
            rejects("pageList", "inline", () -> count(doc));
            rejects("defaultStampPage", "inline", () -> Appearance.defaultStampPage(doc, ""));
            rejects("suggest", "inline", () -> Appearance.suggest(doc, "", 1, 1000, 1000, 10000, 5000, false));
            Incremental inc = new Incremental(doc);
            PdfRef owner = inc.reader.trailer.get("Root").ref();
            rejects("nthPage", "inline", () -> Appearance.nthPage(inc.reader, inc.root().get("Pages"), owner, 1));
            rejects("firstPage", "inline",
                () -> SignatureRevision.firstPage(inc.reader, inc.root().get("Pages"), owner, 0, new Appearance.PageTreeBudget()));
            rejects("prepare", "inline", () -> SignatureRevision.prepare(doc, NOW, "A B", "", null));
            rejects("prepare visible", "inline", () -> SignatureRevision.prepare(doc, NOW, "A B", "", vis()));
        }
        assertEquals("other direct kids are skipped", 1, count(pageTree("<< /Type /Pages /Kids [null 7 << /Foo 1 >> 3 0 R] /Count 1 >>", page)));
    }

    /**
     * Go `validate.objStmIDsPDF`: obj 1 Catalog, obj 4 an unfiltered ObjStm (/N n, data = header + bodies, /First = header
     * length), obj 2 the xref stream (objects 0…5); members maps an object number (3 or 5) to its xref index.
     */
    private static byte[] objStmIdsPdf(int n, String header, Map<Integer, Integer> members) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.writeBytes(latin1("%PDF-1.5\n%" + "x".repeat(300) + "\n"));
        int off1 = b.size();
        b.writeBytes(latin1("1 0 obj\n<< /Type /Catalog >>\nendobj\n"));
        int off4 = b.size();
        String data = header + "<<>> <<>>";
        b.writeBytes(latin1("4 0 obj\n<< /Type /ObjStm /N " + n + " /First " + header.length() + " /Length " + data.length() + " >>\nstream\n"
            + data + "\nendstream\nendobj\n"));
        int off2 = b.size();
        List<byte[]> rows = new ArrayList<>(Arrays.asList(row(0, 0, 0xFF), row(1, off1, 0), row(1, off2, 0), row(0, 0, 0), row(1, off4, 0), row(0, 0, 0)));
        for (Map.Entry<Integer, Integer> m : members.entrySet()) rows.set(m.getKey(), row(2, 4, m.getValue()));
        b.writeBytes(latin1("2 0 obj\n<< /Type /XRef /Size 6 /W [1 2 1] /Index [0 6] /Root 1 0 R /Length 24 >>\nstream\n"));
        for (byte[] r : rows) b.writeBytes(r);
        b.writeBytes(latin1("\nendstream\nendobj\nstartxref\n" + off2 + "\n%%EOF\n"));
        return b.toByteArray();
    }

    private static byte[] row(int t, int f2, int f3) {
        return new byte[] {(byte) t, (byte) (f2 >> 8), (byte) f2, (byte) f3};
    }

    private static Map<Integer, Integer> members(int... kv) {
        Map<Integer, Integer> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put(kv[i], kv[i + 1]);
        return m;
    }

    /** Go `TestCheckStructureObjStmIDs`, same cases: a header that makes Go's first-id-match reader and this index reader read different objects fails. */
    @Test
    public void objStmHeaderIds() {
        Map<Integer, Integer> both = members(3, 0, 5, 1);
        Object[][] cases = {
            {"consistent", 2, "3 0 5 5 ", both, false},
            {"non-integer id (reads as 0) not referenced", 2, "[ 0 5 5 ", members(5, 1), false},
            {"string, hex string and name tokens read as 0", 3, "(a) <0A> /N 0 5 5 ", members(5, 2), false},
            {"malformed hex string ends the header", 2, "<0G> 0 5 5 ", members(5, 1), true},
            {"/N 1: only the first pair is read", 1, "3 0 3 5 ", members(3, 0), false},
            {"duplicate id", 2, "3 0 3 5 ", members(3, 1), true},
            {"duplicate id after the member", 3, "3 0 5 5 3 0 ", both, true},
            {"id disagrees with the xref index", 2, "5 0 3 5 ", both, true},
            {"id 2^32 + 3", 2, "4294967299 0 5 5 ", both, true},
            {"id ≥ 2^21", 2, "2097152 0 5 5 ", members(5, 1), true},
            {"negative id", 2, "-3 0 5 5 ", members(5, 1), true},
            {"id beyond long", 2, "99999999999999999999 0 5 5 ", members(5, 1), true},
            {"xref index beyond the header", 1, "3 0 5 5 ", both, true},
            {"xref index beyond /N", 1, "3 0 ", both, true},
            {"pair ended by a token the library rejects", 2, "3 0 5 ) ", both, true},
        };
        for (Object[] c : cases) {
            @SuppressWarnings("unchecked")
            byte[] doc = objStmIdsPdf((Integer) c[1], (String) c[2], (Map<Integer, Integer>) c[3]);
            boolean ok;
            try {
                Structure.check(doc);
                ok = true;
            } catch (Structure.Failure e) {
                ok = false;
            }
            assertEquals((String) c[0], !(Boolean) c[4], ok);
        }
        try {
            EidPades.suggestPlacement(objStmIdsPdf(2, "5 0 3 5 ", both), new SignatureAppearance(10, 10, 220, 64));
            fail("suggestPlacement: no error");
        } catch (EidPadesException e) {
            assertEquals("PDF_INVALID", e.code());
        }
    }

    /** Two xref streams: the older (6) registers object 5 = (old); the newer (7, /Prev → 6) has one row (type, f2) for 5. */
    private static byte[] xrefStreamsDoc(int type, int f2) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.writeBytes(latin1("%PDF-1.5\n"));
        int o1 = b.size();
        b.writeBytes(latin1("1 0 obj\n<< /Type /Catalog >>\nendobj\n"));
        int o5 = b.size();
        b.writeBytes(latin1("5 0 obj\n(old)\nendobj\n"));
        int oA = b.size();
        byte[][] rowsA = {row(0, 0, 255), row(1, o1, 0), row(0, 0, 0), row(0, 0, 0), row(0, 0, 0), row(1, o5, 0), row(1, oA, 0)};
        b.writeBytes(latin1("6 0 obj\n<< /Type /XRef /Size 7 /W [1 2 1] /Index [0 7] /Root 1 0 R /Length " + rowsA.length * 4 + " >>\nstream\n"));
        for (byte[] r : rowsA) b.writeBytes(r);
        b.writeBytes(latin1("\nendstream\nendobj\n"));
        int oB = b.size();
        b.writeBytes(latin1("7 0 obj\n<< /Type /XRef /Size 8 /W [1 2 1] /Index [5 1 7 1] /Root 1 0 R /Prev " + oA + " /Length 8 >>\nstream\n"));
        b.writeBytes(row(type, f2, 0));
        b.writeBytes(row(1, oB, 0));
        b.writeBytes(latin1("\nendstream\nendobj\nstartxref\n" + oB + "\n%%EOF\n"));
        return b.toByteArray();
    }

    private static PdfObj object5(int type, int f2) {
        return PdfReader.open(xrefStreamsDoc(type, f2)).obj(new PdfRef(5, 0));
    }

    /**
     * A newer xref-stream row marking an object free (type 0) or at offset 0 hides the older entry (null); an unknown row
     * type is refused (ca-eidmongolia-mn docs/specs/hybrid-xref.md R1: the reader reads the xref like the validator).
     */
    @Test
    public void newerFreeXrefStreamEntryHidesOlder() {
        assertTrue("type 0 (free)", object5(0, 0).isNull());
        assertTrue("type 1 at offset 0", object5(1, 0).isNull());
        try {
            object5(3, 0);
            fail("unknown row type read");
        } catch (PdfException expected) {
            // refused
        }
    }

    /** A newer classic table's free entry hides an older table's entry, as in the validator (hybrid-xref.md). */
    @Test
    public void classicFreeEntryHidesOlder() {
        StringBuilder s = new StringBuilder("%PDF-1.4\n");
        int o1 = s.length();
        s.append("1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        int o2 = s.length();
        s.append("2 0 obj\n(old)\nendobj\n");
        int xa = s.length();
        s.append(String.format(Locale.ROOT, "xref\n0 3\n0000000000 65535 f \n%010d 00000 n \n%010d 00000 n \n", o1, o2));
        s.append("trailer\n<< /Size 3 /Root 1 0 R >>\n");
        int xb = s.length();
        s.append("xref\n2 1\n0000000000 00001 f \ntrailer\n<< /Size 3 /Root 1 0 R /Prev ").append(xa).append(" >>\nstartxref\n").append(xb)
            .append("\n%%EOF\n");
        assertTrue(PdfReader.open(latin1(s.toString())).obj(new PdfRef(2, 0)).isNull());
    }

    /** A flate stream listed 1 000 times in /Contents is copied and inflated once per scan; every use is still charged. */
    @Test
    public void repeatedContentStreamInflatedOnce() {
        java.util.zip.Deflater d = new java.util.zip.Deflater();
        d.setInput(latin1("0 0 m\n"));
        d.finish();
        byte[] buf = new byte[256];
        byte[] z = Arrays.copyOf(buf, d.deflate(buf));
        d.end();
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        stream.writeBytes(latin1("<< /Filter /FlateDecode /Length " + z.length + " >>\nstream\n"));
        stream.writeBytes(z);
        stream.writeBytes(latin1("\nendstream"));
        byte[] doc = fxPdf(Arrays.asList("<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R " + LETTER + " /Contents [" + refs(4, 1000) + "] >>", stream.toByteArray()));
        Incremental inc = new Incremental(doc);
        Object[] p = Appearance.nthPage(inc.reader, inc.root().get("Pages"), inc.reader.trailer.get("Root").ref(), 1);
        Occupancy.Scanner s = new Occupancy.Scanner(inc.reader, new long[] {0, 0, 61200, 79200});
        Occupancy.Val pg = new Occupancy.Val(new PdfObj.Dict((PdfDict) p[0]), ((PdfRef) p[1]).id());
        byte[] content = s.pageContent(s.key(pg, "Contents"));
        assertEquals("joined content", 1000 * 6 + 999, content.length);
        assertEquals("inflated once", 1, s.inflates);
    }
}
