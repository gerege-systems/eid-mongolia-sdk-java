package mn.eidmongolia.eid.pades;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Go reference {@code pdfwork.StreamGuard} (v0.33.0, corpus v16) over this package's reader: whether a stream may be read
 * at all. The Go library's stream reader resolves /Length, /Filter (and its array elements), /DecodeParms (its array
 * elements, /Predictor, /Columns) without a cache and allocates by /Columns, so the Go SDK treats a stream as unreadable
 * when, in its raw (unresolved) dictionary:
 * <ul>
 *   <li>/Length, /Filter or /DecodeParms references, at any depth ≤ 32, an object stored in an object stream;</li>
 *   <li>/Filter or /DecodeParms holds any indirect reference (depth &gt; 32 counts as one);</li>
 *   <li>a /DecodeParms parameter dictionary (itself or an array element, depth ≤ 4; deeper counts) has /Predictor other
 *   than the direct integer 1 (a null value included);</li>
 *   <li>/Length is a reference whose object takes more than 4 KiB to read ({@link #MAX_LENGTH_OBJ_BYTES}, the bytes from
 *   its xref offset through "endobj" and the byte after it), or does not resolve to an integer.</li>
 * </ul>
 * This reader has none of those costs, but the verdict and the written bytes must match Go: DSS evidence in such a
 * stream is absent, Complete's old-DSS re-read does not recognise it (a duplicate is written), a seal stamp in one is
 * unreadable. Other dictionary keys do not matter.
 */
final class StreamGuard {
    /** Go maxLengthObjBytes. */
    static final int MAX_LENGTH_OBJ_BYTES = 4 << 10;

    private final PdfReader r;
    private final Set<Integer> inStream = new HashSet<>();
    private final Map<Integer, Boolean> lengthOk = new HashMap<>();

    StreamGuard(PdfReader r) {
        this.r = r;
        for (Map.Entry<Integer, PdfReader.XrefEntry> e : r.xref.entrySet()) if (e.getValue().compressed) inStream.add(e.getKey());
    }

    /** [v] is a stream this SDK must not read (see the class comment); a non-stream is never unsafe. */
    boolean unsafe(PdfObj v) {
        if (!(v instanceof PdfObj.Stream)) return false;
        PdfDict d = ((PdfObj.Stream) v).d();
        for (String k : new String[] {"Length", "Filter", "DecodeParms"}) {
            if (d.entries.containsKey(k) && refsInto(d.get(k), 0)) return true;
        }
        for (String k : new String[] {"Filter", "DecodeParms"}) {
            if (d.entries.containsKey(k) && hasRef(d.get(k), 0)) return true;
        }
        if ((d.entries.containsKey("DecodeParms") || d.nullKeys.contains("DecodeParms")) && predictor(d, "DecodeParms", 0)) return true;
        PdfObj len = d.get("Length");
        if (len instanceof PdfObj.Ref) {
            PdfRef ref = ((PdfObj.Ref) len).r();
            Boolean ok = lengthOk.get(ref.id());
            if (ok == null) {
                ok = measureLength(ref);
                lengthOk.put(ref.id(), ok);
            }
            if (!ok) return true;
        }
        return false;
    }

    /** Go refsInto: a reference to an object stored in an object stream (depth > 32 → no). */
    private boolean refsInto(PdfObj v, int depth) {
        if (depth > 32) return false;
        if (v instanceof PdfObj.Ref) return inStream.contains(((PdfObj.Ref) v).r().id());
        if (v instanceof PdfObj.Dict) {
            for (PdfObj x : ((PdfObj.Dict) v).d().entries.values()) if (refsInto(x, depth + 1)) return true;
        } else if (v instanceof PdfObj.Arr) {
            for (PdfObj x : ((PdfObj.Arr) v).items()) if (refsInto(x, depth + 1)) return true;
        }
        return false;
    }

    /** Go hasRef: any indirect reference (depth > 32 → yes). */
    private static boolean hasRef(PdfObj v, int depth) {
        if (depth > 32) return true;
        if (v instanceof PdfObj.Ref) return true;
        if (v instanceof PdfObj.Dict) {
            for (PdfObj x : ((PdfObj.Dict) v).d().entries.values()) if (hasRef(x, depth + 1)) return true;
        } else if (v instanceof PdfObj.Arr) {
            for (PdfObj x : ((PdfObj.Arr) v).items()) if (hasRef(x, depth + 1)) return true;
        }
        return false;
    }

    /** Go predictor on the value of [key] in [d] (present, perhaps null). */
    private static boolean predictor(PdfDict d, String key, int depth) {
        return predictor(d.get(key), depth);
    }

    /**
     * Go predictor: a parameter dictionary in [v] (the dictionary itself or an array element, depth ≤ 4; deeper → yes) has
     * /Predictor other than the direct integer 1.
     */
    private static boolean predictor(PdfObj v, int depth) {
        if (depth > 4) return true;
        if (v instanceof PdfObj.Dict) {
            PdfDict p = ((PdfObj.Dict) v).d();
            if (!p.has("Predictor")) return false;
            PdfObj x = p.get("Predictor");
            return !(x instanceof PdfObj.Int) || ((PdfObj.Int) x).v() != 1;
        }
        if (v instanceof PdfObj.Arr) {
            List<PdfObj> items = ((PdfObj.Arr) v).items();
            for (PdfObj x : items) if (predictor(x, depth + 1)) return true;
        }
        return false;
    }

    /**
     * Go measureLength: resolving the /Length reference reads at most {@link #MAX_LENGTH_OBJ_BYTES} and yields an integer.
     * The Go library reads `N G obj value endobj` from the xref offset (comments and white space included) plus the byte
     * that ends "endobj"; a missing / generation-mismatched / in-stream entry, another object number, a non-integer
     * value or a missing endobj is unusable.
     */
    private boolean measureLength(PdfRef ref) {
        PdfReader.XrefEntry e = r.xref.get(ref.id());
        if (e == null || e.compressed || e.gen != ref.gen() || e.off <= 0 || e.off >= r.bytes.length) return false;
        // Read through a window one byte longer than the limit: anything that needs more is over the limit anyway.
        byte[] w = Arrays.copyOfRange(r.bytes, e.off, (int) Math.min(r.bytes.length, (long) e.off + MAX_LENGTH_OBJ_BYTES + 1));
        try {
            PdfLexer lx = new PdfLexer(w, 0);
            Integer n = PdfLexer.toInt(lx.word());
            Integer g = PdfLexer.toInt(lx.word());
            if (n == null || g == null || n != ref.id() || g != ref.gen() || !"obj".equals(lx.word())) return false;
            PdfObj o = lx.parseObject();
            if (!(o instanceof PdfObj.Int) || !"endobj".equals(lx.word())) return false;
            // The byte after "endobj" is read too (the keyword's end); at the window's end it lies beyond the limit.
            return lx.pos < w.length && lx.pos + 1 <= MAX_LENGTH_OBJ_BYTES;
        } catch (RuntimeException x) {
            return false;
        }
    }
}
