package mn.eidmongolia.eid.pades.validate;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

/**
 * Go pdfwork.StreamGuard (v0.33.0, corpus v16) in the validator's reader: which DSS streams are absent evidence. The
 * corpus case dss-ocsp-stream-predictor covers the predictor end to end; these pin the other branches.
 */
public class DssGuardTest {
    private static byte[] latin1(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Classic-xref document: object i+1 = objs[i]. */
    private static byte[] doc(List<String> objs) {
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

    private static boolean unsafe(String streamDict, String... more) {
        List<String> objs = new ArrayList<>();
        objs.add("<< /Type /Catalog >>");
        objs.add("<< " + streamDict + " >>\nstream\nabcd\nendstream");
        for (String m : more) objs.add(m);
        DReader r = new DReader(doc(objs));
        return r.resolve(DReader.NO_PTR, new DReader.PRef(2, 0)).unsafeStream();
    }

    @Test
    public void guard() {
        assertFalse("plain", unsafe("/Length 4"));
        assertFalse("Predictor 1", unsafe("/Length 4 /DecodeParms << /Predictor 1 >>"));
        assertTrue("Predictor 12", unsafe("/Length 4 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >>"));
        assertTrue("Predictor null (kept by the reader)", unsafe("/Length 4 /DecodeParms << /Predictor null >>"));
        assertTrue("Predictor in an array element", unsafe("/Length 4 /DecodeParms [null << /Predictor 2 >>]"));
        assertTrue("nested arrays deeper than 4", unsafe("/Length 4 /DecodeParms [[[[[1]]]]]"));
        assertFalse("nested arrays of depth 4", unsafe("/Length 4 /DecodeParms [[[[1]]]]"));
        assertTrue("reference in /Filter", unsafe("/Length 4 /Filter [3 0 R]", "/FlateDecode"));
        assertTrue("reference in /DecodeParms", unsafe("/Length 4 /DecodeParms << /JBIG2Globals 3 0 R >>", "<< >>"));
        assertFalse("indirect /Length, small integer object", unsafe("/Length 3 0 R", "4"));
        assertTrue("indirect /Length, a real", unsafe("/Length 3 0 R", "4.0"));
        assertTrue("indirect /Length, missing object", unsafe("/Length 9 0 R"));
        assertTrue("indirect /Length, padded over 4 KiB", unsafe("/Length 3 0 R", "%" + "x".repeat(5000) + "\n4"));
        assertFalse("indirect /Length, padded under 4 KiB", unsafe("/Length 3 0 R", "%" + "x".repeat(3000) + "\n4"));
    }

    /**
     * The 4 KiB boundary, identical in pades.StreamGuard (StructureV16Test.lengthBoundary): `3 0 obj\n%<pad>\n4\nendobj`
     * plus the byte after "endobj" is 19 + pad bytes — 4 096 is accepted, 4 097 is not (Go: Plain ≤ 4096).
     */
    @Test
    public void lengthBoundary() {
        assertFalse("4096 bytes", unsafe("/Length 3 0 R", "%" + "x".repeat(4077) + "\n4"));
        assertTrue("4097 bytes", unsafe("/Length 3 0 R", "%" + "x".repeat(4078) + "\n4"));
    }
}
