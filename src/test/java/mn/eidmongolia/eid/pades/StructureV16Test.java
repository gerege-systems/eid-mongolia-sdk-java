package mn.eidmongolia.eid.pades;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.Deflater;
import org.junit.Test;

/**
 * Corpus-v16 rules of the structure pre-check and the writer-side reader (Go reference v0.33.0 nesting.go, objstm.go,
 * pdfwork.StreamGuard) at and just past each bound, plus this SDK's own reader bounds (predictor row allocation, the
 * endstream search, the per-reader stream work limit).
 */
public class StructureV16Test {
    private static final long BOUND_MS = 5_000;

    private static byte[] latin1(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static boolean accepted(byte[] doc) {
        long t0 = System.nanoTime();
        try {
            Structure.check(doc);
            return true;
        } catch (Structure.Failure e) {
            return false;
        } finally {
            assertTrue("time bound", (System.nanoTime() - t0) / 1_000_000 < BOUND_MS);
        }
    }

    /** One stream object with dictionary entries [dict] (and 4 data bytes). */
    private static byte[] streamDoc(String dict) {
        return latin1("%PDF-1.7\n1 0 obj\n<< " + dict + " /Length 4 >>\nstream\nabcd\nendstream\nendobj\n%%EOF\n");
    }

    /** An xref-stream-typed object with [dict] (no data). */
    private static byte[] xrefDoc(String dict) {
        return latin1("%PDF-1.7\n1 0 obj\n<< /Type /XRef /Size 3 /W [1 2 1] " + dict + " /Length 0 >>\nstream\n\nendstream\nendobj\n%%EOF\n");
    }

    @Test
    public void predictorColumnsEveryStream() {
        assertTrue("Columns 2^20", accepted(streamDoc("/Type /XObject /DecodeParms << /Predictor 12 /Columns 1048576 >>")));
        assertFalse("Columns 2^20 + 1", accepted(streamDoc("/Type /XObject /DecodeParms << /Predictor 12 /Columns 1048577 >>")));
        assertFalse("Columns 0", accepted(streamDoc("/DecodeParms << /Columns 0 >>")));
        assertFalse("Columns real", accepted(streamDoc("/DecodeParms << /Columns 5.0 >>")));
        assertFalse("Columns name", accepted(streamDoc("/DecodeParms << /Columns /x >>")));
        assertFalse("Columns out of int64", accepted(streamDoc("/DecodeParms << /Columns 99999999999999999999 >>")));
        assertFalse("Columns in an array element", accepted(streamDoc("/DecodeParms [null << /Predictor 12 /Columns 1048577 >>]")));
        assertFalse("Columns by reference", accepted(streamDoc("/DecodeParms << /Predictor 12 /Columns 5 0 R >>")));
        assertFalse("Predictor by reference", accepted(streamDoc("/DecodeParms << /Predictor 5 0 R /Columns 4 >>")));
        assertFalse("DecodeParms array element by reference", accepted(streamDoc("/DecodeParms [5 0 R]")));
        assertTrue("other references in DecodeParms", accepted(streamDoc("/DecodeParms << /JBIG2Globals 5 0 R >>")));
        assertTrue("a dictionary without a stream counts too (accepted value)", accepted(latin1("%PDF-1.7\n1 0 obj\n<< /DecodeParms << /Columns 7 >> >>\nendobj\n%%EOF\n")));
        assertFalse("a dictionary without a stream counts too", accepted(latin1("%PDF-1.7\n1 0 obj\n<< /DecodeParms << /Columns -7 >> >>\nendobj\n%%EOF\n")));
    }

    /** A /DecodeParms array reference is accepted only for an image codec (Go TestCheckStructureImageParmsRef). */
    @Test
    public void imageParmsReference() {
        assertTrue("scanner image: Flate + DCT, [null ref]", accepted(streamDoc("/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 2 0 R]")));
        assertTrue("/DecodeParms before /Filter", accepted(streamDoc("/DecodeParms [null 2 0 R] /Filter [/FlateDecode /DCTDecode]")));
        assertTrue("single image codec", accepted(streamDoc("/Filter [/JBIG2Decode] /DecodeParms [2 0 R]")));
        assertTrue("CCITT and JPX", accepted(streamDoc("/Filter [/CCITTFaxDecode /JPXDecode] /DecodeParms [2 0 R 2 0 R]")));
        assertTrue("a direct parameter dictionary before the reference", accepted(streamDoc("/Filter [/FlateDecode /DCTDecode] /DecodeParms [<< /Predictor 12 /Columns 8 >> 2 0 R]")));
        assertFalse("the reference belongs to FlateDecode", accepted(streamDoc("/Filter [/FlateDecode /DCTDecode] /DecodeParms [2 0 R null]")));
        assertFalse("both elements, one FlateDecode", accepted(streamDoc("/Filter [/DCTDecode /FlateDecode] /DecodeParms [2 0 R 2 0 R]")));
        assertFalse("other filter name", accepted(streamDoc("/Filter [/LZWDecode] /DecodeParms [2 0 R]")));
        assertFalse("abbreviated filter name", accepted(streamDoc("/Filter [/DCT] /DecodeParms [2 0 R]")));
        assertFalse("no /Filter", accepted(streamDoc("/DecodeParms [2 0 R]")));
        assertFalse("/Filter is a name", accepted(streamDoc("/Filter /DCTDecode /DecodeParms [2 0 R]")));
        assertFalse("/Filter is a reference", accepted(streamDoc("/Filter 2 0 R /DecodeParms [2 0 R]")));
        assertFalse("/Filter holds a reference", accepted(streamDoc("/Filter [2 0 R /DCTDecode] /DecodeParms [null 2 0 R]")));
        assertFalse("/Filter holds a null", accepted(streamDoc("/Filter [null /DCTDecode] /DecodeParms [null 2 0 R]")));
        assertFalse("/Filter holds an array", accepted(streamDoc("/Filter [[/FlateDecode] /DCTDecode] /DecodeParms [null 2 0 R]")));
        assertFalse("more parameters than filters", accepted(streamDoc("/Filter [/DCTDecode] /DecodeParms [null 2 0 R]")));
        assertFalse("the last duplicate /Filter counts", accepted(streamDoc("/Filter [/DCTDecode] /Filter [/FlateDecode] /DecodeParms [2 0 R]")));
        assertFalse("a duplicate /Filter null", accepted(streamDoc("/Filter [/DCTDecode] /Filter null /DecodeParms [2 0 R]")));
        assertFalse("a scalar parameter element", accepted(streamDoc("/Filter [/FlateDecode /DCTDecode] /DecodeParms [5 2 0 R]")));
        assertFalse("/Columns reference beside an image codec", accepted(streamDoc("/Filter [/DCTDecode] /DecodeParms [<< /Columns 2 0 R >>]")));
        assertFalse("/Columns over the limit beside an image codec", accepted(streamDoc("/Filter [/DCTDecode] /DecodeParms [<< /Columns 1048577 >>]")));
        assertFalse("/Type /ObjStm", accepted(streamDoc("/Type /ObjStm /N 1 /First 4 /Filter [/DCTDecode] /DecodeParms [2 0 R]")));
        assertFalse("/Type /XRef", accepted(streamDoc("/Type /XRef /Size 1 /W [1 1 1] /Filter [/DCTDecode] /DecodeParms [2 0 R]")));
    }

    @Test
    public void predictorColumnsXrefStream() {
        assertTrue("xref Columns 64", accepted(xrefDoc("/DecodeParms << /Predictor 12 /Columns 64 >>")));
        assertFalse("xref Columns 65", accepted(xrefDoc("/DecodeParms << /Predictor 12 /Columns 65 >>")));
        assertFalse("xref: any reference in DecodeParms", accepted(xrefDoc("/DecodeParms << /Predictor 12 /Columns 4 /Foo 5 0 R >>")));
    }

    /** An unfiltered object stream with [pairs] header pairs (all at offset 0). */
    private static byte[] objStm(int pairs) {
        StringBuilder h = new StringBuilder();
        for (int i = 0; i < pairs; i++) h.append(i + 2).append(" 0 ");
        String data = h + "1 ";
        return latin1("%PDF-1.7\n1 0 obj\n<< /Type /ObjStm /N " + pairs + " /First " + h.length() + " >>\nstream\n" + data
            + "\nendstream\nendobj\n%%EOF\n");
    }

    @Test
    public void objectStreamPairReads() {
        assertTrue("5 792 members (pairs² ≤ 2^25)", accepted(objStm(5792)));
        assertFalse("5 793 members (pairs² > 2^25)", accepted(objStm(5793)));
    }

    private static byte[] deflate(byte[] b) {
        Deflater d = new Deflater(9);
        d.setInput(b);
        d.finish();
        ByteArrayOutputStream z = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        while (!d.finished()) z.write(buf, 0, d.deflate(buf));
        d.end();
        return z.toByteArray();
    }

    /** One FlateDecode object stream: [pairs] members all at the end of [gap] blank bytes; [length] adds a direct /Length. */
    private static byte[] flateObjStm(int pairs, int gap, boolean length, int padding) {
        StringBuilder h = new StringBuilder();
        for (int i = 0; i < pairs; i++) h.append(i + 2).append(' ').append(gap).append(' ');
        byte[] data = latin1(h + " ".repeat(gap) + "1 ");
        byte[] z = deflate(data);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes(latin1("%PDF-1.7\n1 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /N " + pairs + " /First " + h.length()
            + (length ? " /Length " + z.length : "") + " >>\nstream\n"));
        o.writeBytes(z);
        o.writeBytes(latin1("\nendstream\nendobj\n%" + "x".repeat(padding) + "\n%%EOF\n"));
        return o.toByteArray();
    }

    @Test
    public void objectStreamDecodeWork() {
        // 1 000 members at the end of ~1 MB: Σ pairs × max(n, c) ≈ 1.01·10^9 ≤ 2^30 and pairs² = 10^6 hold. With a direct
        // /Length the compressed length c is a few KiB → decode work ≈ 1.1·10^9 ≤ 2^33. Without one, c = the rest of the
        // file (300 KB of comment padding) → posSum + 32 × ⌊posSum / n⌋ × c ≈ 1.06·10^10 > 2^33.
        assertTrue("c = direct /Length", accepted(flateObjStm(1000, 1_000_000, true, 300_000)));
        assertFalse("c = rest of the file", accepted(flateObjStm(1000, 1_000_000, false, 300_000)));
    }

    private static byte[] xrefStreamDoc(List<String> objs, int[][] compressed) {
        return xrefStreamDoc(objs, compressed, "", false);
    }

    /**
     * A document with objects [objs] (object i+1 = objs[i]) and an xref stream (/W [1 4 2], [xrefExtra] added to its
     * dictionary, FlateDecode when [flate]); [compressed] = {id, container, index} rows of type 2.
     */
    private static byte[] xrefStreamDoc(List<String> objs, int[][] compressed, String xrefExtra, boolean flate) {
        return xrefStreamDoc(objs, compressed, xrefExtra, flate, false);
    }

    /** PNG Up (predictor 12) rows of [rowLen] bytes: each row = 2, then the byte-wise difference to the previous row. */
    private static byte[] pngUp(byte[] rows, int rowLen) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] prev = new byte[rowLen];
        for (int r = 0; r + rowLen <= rows.length; r += rowLen) {
            o.write(2);
            for (int i = 0; i < rowLen; i++) {
                o.write((byte) (rows[r + i] - prev[i]));
                prev[i] = rows[r + i];
            }
        }
        return o.toByteArray();
    }

    private static byte[] xrefStreamDoc(List<String> objs, int[][] compressed, String xrefExtra, boolean flate, boolean predictor) {
        return xrefStreamDoc(objs, compressed, xrefExtra, flate, predictor, -1);
    }

    /** [badRow] ≥ 0: that PNG-Up row's filter tag is 0 (None) instead of 2 (Up). */
    private static byte[] xrefStreamDoc(List<String> objs, int[][] compressed, String xrefExtra, boolean flate, boolean predictor, int badRow) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes(latin1("%PDF-1.7\n"));
        int n = objs.size() + 2; // + object 0 + the xref stream
        long[] off = new long[n];
        for (int i = 0; i < objs.size(); i++) {
            off[i + 1] = o.size();
            o.writeBytes(latin1((i + 1) + " 0 obj\n" + objs.get(i) + "\nendobj\n"));
        }
        int xid = n - 1;
        off[xid] = o.size();
        ByteArrayOutputStream rows = new ByteArrayOutputStream();
        for (int id = 0; id < n; id++) {
            int[] c = null;
            for (int[] x : compressed) if (x[0] == id) c = x;
            if (id == 0) {
                rows.writeBytes(new byte[] {0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff});
            } else if (c != null) {
                rows.writeBytes(new byte[] {2, 0, 0, 0, (byte) c[1], 0, (byte) c[2]});
            } else {
                long v = off[id];
                rows.writeBytes(new byte[] {1, (byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v, 0, 0});
            }
        }
        byte[] plain = predictor ? pngUp(rows.toByteArray(), 7) : rows.toByteArray();
        if (badRow >= 0) plain[badRow * 8] = 0;
        byte[] r = flate ? deflate(plain) : plain;
        o.writeBytes(latin1(xid + " 0 obj\n<< /Type /XRef /Size " + n + " /W [1 4 2] /Root 1 0 R" + xrefExtra + (flate ? " /Filter /FlateDecode" : "")
            + " /Length " + r.length + " >>\nstream\n"));
        o.writeBytes(r);
        o.writeBytes(latin1("\nendstream\nendobj\nstartxref\n" + off[xid] + "\n%%EOF\n"));
        return o.toByteArray();
    }

    private static String objStmObj(String extra) {
        String data = "3 0 << /K 1 >>";
        return "<< /Type /ObjStm /N 1 /First 4" + extra + " /Length " + data.length() + " >>\nstream\n" + data + "\nendstream";
    }

    @Test
    public void objectStreamExtends() {
        List<String> objs = new ArrayList<>();
        objs.add("<< /Type /Catalog >>");
        objs.add(objStmObj(""));
        objs.add("null"); // placeholder for object 3 (compressed)
        objs.add(objStmObj(""));
        int[][] c = {{3, 2, 0}};
        // object 3 lives in object stream 2; a classic placeholder text stays in the file but the xref row is type 2
        assertTrue("container without /Extends", accepted(xrefStreamDoc(objs, c)));
        objs.set(1, objStmObj(" /Extends 4 0 R"));
        assertFalse("container with /Extends", accepted(xrefStreamDoc(objs, c)));
        objs.set(1, objStmObj(" /Extends null"));
        assertFalse("container with /Extends null (present in the Go reader's map)", accepted(xrefStreamDoc(objs, c)));
    }

    @Test
    public void predictorRowNotAllocatedBeyondTheData() {
        // /Colors (2^28 − 1) × 8 bits once gave a 268 435 455-int row (1 GiB) before the first row was read; /Colors is
        // now ignored like the Go library (rows of 1 + /Columns).
        List<String> objs = new ArrayList<>();
        objs.add("<< /Type /Catalog >>");
        byte[] hostile = xrefStreamDoc(objs, new int[0][], " /DecodeParms << /Predictor 12 /Columns 1 /Colors 268435455 >>", true);
        long t0 = System.nanoTime();
        try {
            PdfReader.open(hostile);
        } catch (PdfException e) {
            // a rejected xref is fine; an OutOfMemoryError is not
        }
        assertTrue((System.nanoTime() - t0) / 1_000_000 < BOUND_MS);
        accepted(hostile); // the pre-check (Go rule: /Columns ≤ 64) does not look at /Colors; its reader must not fail either
    }

    /** A classic-xref document whose object i+1 is objs[i]. */
    static byte[] classicDoc(List<String> objs) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes(latin1("%PDF-1.7\n"));
        long[] off = new long[objs.size() + 1];
        for (int i = 0; i < objs.size(); i++) {
            off[i + 1] = o.size();
            o.writeBytes(latin1((i + 1) + " 0 obj\n" + objs.get(i) + "\nendobj\n"));
        }
        long xref = o.size();
        StringBuilder x = new StringBuilder("xref\n0 " + (objs.size() + 1) + "\n0000000000 65535 f \n");
        for (int i = 1; i <= objs.size(); i++) x.append(String.format("%010d 00000 n \n", off[i]));
        x.append("trailer\n<< /Size ").append(objs.size() + 1).append(" /Root 1 0 R >>\nstartxref\n").append(xref).append("\n%%EOF\n");
        o.writeBytes(latin1(x.toString()));
        return o.toByteArray();
    }

    @Test
    public void predictorLikeGo() {
        // Rows PNG-Up encoded for /Columns 7 (the /W row): this reader resolves the same table as the Go library.
        List<String> objs = new ArrayList<>();
        objs.add("<< /Type /Catalog /Marker 42 >>");
        objs.add("<< /Other 1 >>");
        String extra = " /DecodeParms << /Predictor 12 /Columns 7 >>";
        byte[] doc0 = xrefStreamDoc(objs, new int[0][], extra, true, true);
        assertTrue(extra, accepted(doc0));
        PdfReader r = PdfReader.open(doc0);
        assertEquals(extra, 42L, (long) r.get(r.obj(new PdfRef(1, 0)).dict(), "Marker").asLong());
        assertEquals(extra, 1L, (long) r.get(r.obj(new PdfRef(2, 0)).dict(), "Other").asLong());
        // /Colors 2 /BitsPerComponent 16: the Go library ignores them, the validator's xref view rejects them — the reader
        // reads the xref like the validator (ca-eidmongolia-mn docs/specs/hybrid-xref.md), so the file is not signed.
        try {
            PdfReader.open(xrefStreamDoc(objs, new int[0][], " /DecodeParms << /Predictor 12 /Columns 7 /Colors 2 /BitsPerComponent 16 >>",
                true, true));
            fail("/Colors 2 read");
        } catch (PdfException expected) {
            // refused
        }
        // Any predictor but 12 (Go panics): the xref stream does not read.
        for (String p : new String[] {"1", "2", "10", "15"}) {
            byte[] doc = xrefStreamDoc(objs, new int[0][], " /DecodeParms << /Predictor " + p + " /Columns 7 >>", true, true);
            try {
                PdfReader.open(doc);
                fail("predictor " + p + " read");
            } catch (PdfException expected) {
                // ok
            }
        }
    }

    @Test
    public void predictorRowNotUpIsError() {
        // Go pngUpReader (gerege-systems/pdf read.go:1029-1030): a row whose tag is not 2 → "malformed PNG-Up encoding",
        // and readXrefStreamData (read.go:416-420) fails on it — no partial xref table.
        List<String> objs = new ArrayList<>();
        objs.add("<< /Type /Catalog /Marker 42 >>");
        objs.add("<< /Other 1 >>");
        String extra = " /DecodeParms << /Predictor 12 /Columns 7 >>";
        for (int bad = 0; bad < 4; bad++) {
            byte[] doc = xrefStreamDoc(objs, new int[0][], extra, true, true, bad);
            try {
                PdfReader.open(doc);
                fail("row " + bad + " with tag 0 read");
            } catch (PdfException expected) {
                // ok
            }
        }
    }

    @Test(timeout = 10_000)
    public void negativeAndHugeOffsetsTerminate() {
        // TS hung (OOM) on this xref row; every reader here must reject or ignore it at once.
        List<String> objs = new ArrayList<>();
        objs.add("<< /Type /Catalog >>");
        objs.add("<< /Other 1 >>");
        String good = new String(classicDoc(objs), StandardCharsets.ISO_8859_1);
        String[] rows = {"-9223372036854775808 00000 n", "9223372036854775807 00000 n", "-0000000001 00000 n", "0099999999 00000 n"};
        for (String row : rows) {
            String doc = good.replaceFirst("\\d{10} 00000 n (\\n)(?=\\d{10} 00000 n \\ntrailer)", row + " \n");
            assertTrue(row, doc.contains(row));
            byte[] b = latin1(doc);
            try {
                PdfReader r = PdfReader.open(b);
                r.obj(new PdfRef(1, 0));
            } catch (PdfException ok) {
                // rejected
            }
            accepted(b);
        }
        // object-stream header offsets that point before or past the decoded data
        for (String hdr : new String[] {"3 -100", "3 -2147483648", "3 2147483647", "3 999"}) {
            String data = hdr + " << /K 1 >>";
            List<String> o2 = new ArrayList<>();
            o2.add("<< /Type /Catalog >>");
            o2.add("<< /Type /ObjStm /N 1 /First " + (hdr.length() + 1) + " /Length " + data.length() + " >>\nstream\n" + data + "\nendstream");
            o2.add("null");
            byte[] b = xrefStreamDoc(o2, new int[][] {{3, 2, 0}});
            try {
                PdfObj x = PdfReader.open(b).obj(new PdfRef(3, 0));
                fail(hdr + " read as " + x);
            } catch (PdfException expected) {
                // ok
            }
            accepted(b);
        }
    }

    /** The 4 KiB boundary of an indirect /Length object — identical in validate.DssGuardTest.lengthBoundary. */
    @Test
    public void lengthBoundary() {
        assertFalse("4096 bytes", unsafe("/Length 3 0 R", "%" + "x".repeat(4077) + "\n4"));
        assertTrue("4097 bytes", unsafe("/Length 3 0 R", "%" + "x".repeat(4078) + "\n4"));
    }

    /** Five FlateDecode object streams of 55 MiB each (one member, "N 0 << /K 1 >>") and their members in the xref. */
    private static byte[] flBombs() {
        int k = 5;
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes(latin1("%PDF-1.7\n"));
        int n = 2 + 2 * k + 1; // 0, catalog, k containers, k members, xref
        long[] off = new long[n];
        off[1] = o.size();
        o.writeBytes(latin1("1 0 obj\n<< /Type /Catalog >>\nendobj\n"));
        for (int i = 0; i < k; i++) {
            int id = 2 + i;
            int member = 2 + k + i;
            byte[] head = latin1(member + " 0 ");
            byte[] data = new byte[55 << 20];
            java.util.Arrays.fill(data, (byte) ' ');
            System.arraycopy(head, 0, data, 0, head.length);
            byte[] obj = latin1("<< /K 1 >>");
            System.arraycopy(obj, 0, data, 16, obj.length);
            byte[] z = deflate(data);
            off[id] = o.size();
            o.writeBytes(latin1(id + " 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /N 1 /First 16 /Length " + z.length + " >>\nstream\n"));
            o.writeBytes(z);
            o.writeBytes(latin1("\nendstream\nendobj\n"));
        }
        int xid = n - 1;
        off[xid] = o.size();
        ByteArrayOutputStream rows = new ByteArrayOutputStream();
        for (int id = 0; id < n; id++) {
            if (id == 0) {
                rows.writeBytes(new byte[] {0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff});
            } else if (id >= 2 + k && id < 2 + 2 * k) {
                rows.writeBytes(new byte[] {2, 0, 0, 0, (byte) (id - k), 0, 0});
            } else {
                long v = off[id];
                rows.writeBytes(new byte[] {1, (byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v, 0, 0});
            }
        }
        byte[] r = rows.toByteArray();
        o.writeBytes(latin1(xid + " 0 obj\n<< /Type /XRef /Size " + n + " /W [1 4 2] /Root 1 0 R /Length " + r.length + " >>\nstream\n"));
        o.writeBytes(r);
        o.writeBytes(latin1("\nendstream\nendobj\nstartxref\n" + off[xid] + "\n%%EOF\n"));
        return o.toByteArray();
    }

    @Test
    public void workLimitPropagates() {
        byte[] doc = flBombs();
        // The stamp scan reads every object: it fails instead of skipping the later candidates.
        try {
            Precheck.docIdFromStamps(doc, java.util.Map.of(999, 1));
            fail("docIdFromStamps skipped the work limit");
        } catch (PdfReader.WorkLimit expected) {
            // ok
        }
        // The verify-page scan: PDF_INVALID instead of "no docId".
        try {
            Precheck.docIdFromPage(doc);
            fail("docIdFromPage skipped the work limit");
        } catch (EidPadesException e) {
            assertEquals("PDF_INVALID", e.code());
        }
        // The structure pre-check's header-id read: fail closed (a Java-stricter divergence from Go, documented).
        assertFalse(accepted(doc));
    }

    @Test
    public void endstreamSearchIsLinear() {
        // 30 000 streams whose /Length is wrong and one "endstream" at the very end: every stream used to scan to it.
        int n = 30_000;
        List<String> objs = new ArrayList<>();
        objs.add("<< /Type /Catalog >>");
        for (int i = 0; i < n; i++) objs.add("<< /Length 0 >>\nstream\nxy");
        objs.add("<< /Length 0 >>\nstream\nz\nendstream");
        PdfReader r = PdfReader.open(classicDoc(objs));
        long t0 = System.nanoTime();
        int streams = 0;
        for (int id : r.objectIds()) {
            try {
                if (r.obj(new PdfRef(id, 0)) instanceof PdfObj.Stream) streams++;
            } catch (PdfException e) {
                // not a stream
            }
        }
        assertEquals(n + 1, streams);
        assertTrue((System.nanoTime() - t0) / 1_000_000 < BOUND_MS);
        // The result is the one the plain search gave: the data runs to the next "endstream".
        PdfObj.Stream last = (PdfObj.Stream) r.obj(new PdfRef(n + 2, 0));
        assertArrayEquals(latin1("z"), java.util.Arrays.copyOfRange(r.bytes, last.start(), last.end()));
    }

    @Test
    public void readerStreamWorkLimit() {
        // Five 60 MiB zlib bombs (/Fl is no longer decoded — Go applyFilter reads FlateDecode only, pdf read.go:984-988)
        // exceed the reader's 256 MiB stream work limit.
        byte[] bomb = deflate(new byte[60 << 20]);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes(latin1("%PDF-1.7\n"));
        int k = 5;
        long[] off = new long[k + 2];
        off[1] = o.size();
        o.writeBytes(latin1("1 0 obj\n<< /Type /Catalog >>\nendobj\n"));
        for (int i = 0; i < k; i++) {
            off[i + 2] = o.size();
            o.writeBytes(latin1((i + 2) + " 0 obj\n<< /Filter /FlateDecode /Length " + bomb.length + " >>\nstream\n"));
            o.writeBytes(bomb);
            o.writeBytes(latin1("\nendstream\nendobj\n"));
        }
        long xref = o.size();
        StringBuilder x = new StringBuilder("xref\n0 " + (k + 2) + "\n0000000000 65535 f \n");
        for (int i = 1; i <= k + 1; i++) x.append(String.format("%010d 00000 n \n", off[i]));
        x.append("trailer\n<< /Size ").append(k + 2).append(" /Root 1 0 R >>\nstartxref\n").append(xref).append("\n%%EOF\n");
        o.writeBytes(latin1(x.toString()));
        PdfReader r = PdfReader.open(o.toByteArray());
        try {
            for (int i = 0; i < k; i++) r.decodedStream(r.obj(new PdfRef(i + 2, 0)));
            fail("the work limit was not reached");
        } catch (PdfReader.WorkLimit e) {
            // expected
        }
    }

    private static boolean unsafe(String streamDict, String... more) {
        List<String> objs = new ArrayList<>();
        objs.add("<< /Type /Catalog >>");
        objs.add("<< " + streamDict + " >>\nstream\nabcd\nendstream");
        for (String m : more) objs.add(m);
        PdfReader r = PdfReader.open(classicDoc(objs));
        return new StreamGuard(r).unsafe(r.obj(new PdfRef(2, 0)));
    }

    @Test
    public void streamGuard() {
        assertFalse("plain", unsafe("/Length 4"));
        assertFalse("Predictor 1", unsafe("/Length 4 /DecodeParms << /Predictor 1 >>"));
        assertTrue("Predictor 12", unsafe("/Length 4 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >>"));
        assertTrue("Predictor null", unsafe("/Length 4 /DecodeParms << /Predictor null >>"));
        assertTrue("Predictor 1.0", unsafe("/Length 4 /DecodeParms << /Predictor 1.0 >>"));
        assertTrue("Predictor in an array element", unsafe("/Length 4 /DecodeParms [null << /Predictor 2 >>]"));
        assertTrue("reference in /Filter", unsafe("/Length 4 /Filter [3 0 R]", "/FlateDecode"));
        assertTrue("reference in /DecodeParms", unsafe("/Length 4 /DecodeParms << /JBIG2Globals 3 0 R >>", "<< >>"));
        assertFalse("indirect /Length, small integer object", unsafe("/Length 3 0 R", "4"));
        assertTrue("indirect /Length, not an integer", unsafe("/Length 3 0 R", "4.0"));
        assertTrue("indirect /Length, a reference", unsafe("/Length 3 0 R", "4 0 R", "4"));
        assertTrue("indirect /Length, missing object", unsafe("/Length 9 0 R"));
        assertTrue("indirect /Length, padded over 4 KiB", unsafe("/Length 3 0 R", "%" + "x".repeat(5000) + "\n4"));
        assertFalse("indirect /Length, padded under 4 KiB", unsafe("/Length 3 0 R", "%" + "x".repeat(3000) + "\n4"));
        assertFalse("a non-stream", new StreamGuard(PdfReader.open(classicDoc(List.of("<< /Type /Catalog >>")))).unsafe(PdfObj.NULL));
    }
}
