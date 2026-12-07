package mn.eidmongolia.eid.pades;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import mn.eidmongolia.eid.internal.Text;
import mn.eidmongolia.eid.pades.validate.Engine;

/**
 * Cross-reference structure of a PDF (classic tables, xref streams, hybrid files, object streams) + indirect object
 * resolution (the digitorus/pdf subset the Go writer uses). Reading compressed input streams uses [Inflater] — only
 * WRITING is uncompressed (cross-SDK byte identity). Not thread-safe (per-call instances only).
 */
final class PdfReader {
    /** Offset entry ([stream] < 0) or compressed entry (object [index] of object stream [stream]). */
    /**
     * Where the Go library panics while setting a stream reader up (pdf read.go Value.Reader / applyFilter, v0.1.4
     * :956-1000): /Filter neither null, a name nor an array; a filter other than FlateDecode; a zlib header that does not
     * read (zlib.NewReader); a /Predictor present but not 12. A read error AFTER the setup (corrupt or truncated data) is
     * an ordinary {@link PdfException}. Callers that skip unreadable data (Go: {@code err != nil}) must not skip this.
     */
    static final class Unsupported extends PdfException {
        Unsupported(String m) {
            super(m);
        }
    }

    /** This reader's work limit was exceeded ({@link #MAX_WORK}) — the operation fails (PDF_INVALID). */
    static final class WorkLimit extends PdfException {
        WorkLimit() {
            super("PDF stream work limit exceeded");
        }
    }

    private void charge(long n) {
        work += n;
        if (work > MAX_WORK) throw new WorkLimit();
    }

    static final class XrefEntry {
        final boolean compressed;
        final int off;
        final int gen;
        final int stream;
        final int index;

        private XrefEntry(boolean compressed, int off, int gen, int stream, int index) {
            this.compressed = compressed;
            this.off = off;
            this.gen = gen;
            this.stream = stream;
            this.index = index;
        }

        static XrefEntry offset(int off, int gen) {
            return new XrefEntry(false, off, gen, -1, -1);
        }

        static XrefEntry inStream(int stream, int index) {
            return new XrefEntry(true, 0, 0, stream, index);
        }

        /** The same row (hybrid R2: a table and an /XRefStm row for one id must be identical). */
        boolean same(XrefEntry o) {
            return compressed == o.compressed && off == o.off && gen == o.gen && stream == o.stream && index == o.index;
        }
    }

    private static final class ObjStm {
        final int first;
        final List<int[]> offsets;
        final byte[] data;

        ObjStm(int first, List<int[]> offsets, byte[] data) {
            this.first = first;
            this.offsets = offsets;
            this.data = data;
        }
    }

    final byte[] bytes;
    /** Header version, e.g. "1.3". */
    final String version;
    /** Latest trailer (for an xref stream: its dictionary). */
    final PdfDict trailer;
    /** `startxref` of the file — the new revision's /Prev. */
    final int startXref;
    /** The latest xref section is a stream (the new revision writes the same kind). */
    final boolean xrefIsStream;
    final Map<Integer, XrefEntry> xref;
    private final Map<PdfRef, PdfObj> cache = new HashMap<>();
    /** Objects being parsed right now (re-entry guard, see [obj]). */
    private final Set<PdfRef> loading = new HashSet<>();
    private static final int MAX_LOADING = 64;
    private final Map<Integer, ObjStm> objStmCache = new HashMap<>();
    /**
     * Bytes this reader has copied out of streams or inflated ({@link #decodedStream}): at most {@link #MAX_WORK}, else
     * {@link WorkLimit}. The structure pre-check caps the inflated size of FlateDecode object and xref streams (32 MiB), but
     * not of other streams or of the /Fl abbreviation this reader also decodes — without a total, a document of many
     * small zlib bombs could make one reader inflate (and the object-stream cache keep) 64 MiB per stream.
     */
    static final long MAX_WORK = 256L << 20;
    private long work;
    /** Positions of every "endstream" in [bytes], built on first use (a stream without a usable /Length). */
    private int[] endstreams;

    private PdfReader(byte[] bytes, String version, PdfDict trailer, int startXref, boolean xrefIsStream, Map<Integer, XrefEntry> xref) {
        this.bytes = bytes;
        this.version = version;
        this.trailer = trailer;
        this.startXref = startXref;
        this.xrefIsStream = xrefIsStream;
        this.xref = xref;
    }

    int maxObjectId() {
        int m = 0;
        for (int k : xref.keySet()) m = Math.max(m, k);
        return m;
    }

    /** Object numbers in ascending order (Go digitorus `Xref()` iteration order). */
    List<Integer> objectIds() {
        List<Integer> l = new ArrayList<>(xref.keySet());
        Collections.sort(l);
        return l;
    }

    private static final class Section {
        final PdfDict dict;
        final boolean isStream;
        final Map<Integer, XrefEntry> entries;
        /** Xref stream: ids whose first row is free (type 0) or type 1 at offset 0 (Go: the slot is taken, reads as null). */
        final Set<Integer> hidden;

        Section(PdfDict dict, boolean isStream, Map<Integer, XrefEntry> entries, Set<Integer> hidden) {
            this.dict = dict;
            this.isStream = isStream;
            this.entries = entries;
            this.hidden = hidden;
        }
    }

    static PdfReader open(byte[] data) {
        String version = headerVersion(data);
        Integer sx = findStartXref(data);
        if (sx == null) throw new PdfException("startxref not found");
        Set<Integer> seen = new HashSet<>();
        Integer offset = sx;
        Section first = null;
        Map<Integer, XrefEntry> entries = new HashMap<>();
        // Go reader: an xref-stream row of type 0 (free) or type 1 with offset 0 occupies its id — older sections cannot
        // fill it and the object reads as null. A classic table's free entry does not.
        Set<Integer> hidden = new HashSet<>();
        // Ids a newer hybrid stream marked free (R4: an older in-use row is ambiguous).
        Set<Integer> stmFreeAbove = new HashSet<>();
        boolean hybrid = false;
        // One reader for every xref stream section: their decoding shares one work budget (MAX_WORK).
        PdfReader bare = new PdfReader(data, "", new PdfDict(), 0, false, Collections.emptyMap());
        while (offset != null) {
            int off = offset;
            if (seen.contains(off)) break;
            if (seen.size() >= 512 || off < 0 || off >= data.length) throw new PdfException("bad xref offset");
            seen.add(off);
            Section sec = readSection(data, off, bare);
            if (first == null) first = sec;
            // Hybrid file (ISO 32000-1 §7.5.8.4, ca-eidmongolia-mn docs/specs/hybrid-xref.md — the CA validator's rules,
            // iOS/Android identical): the table's in-use rows win, the /XRefStm stream fills the rest. Anything the
            // validator rejects is refused here before signing: /XRefStm not a positive in-file offset of an unseen xref
            // stream (R1), an id in use in both with different rows (R2), a stream free row hiding an older section's
            // object (R4).
            Map<Integer, XrefEntry> merged = new HashMap<>(sec.entries);
            Set<Integer> stmFree = Collections.emptySet();
            if (!sec.isStream && !sec.dict.get("XRefStm").isNull()) {
                hybrid = true;
                Long stmL = sec.dict.get("XRefStm").asLong();
                if (stmL == null || stmL < 1 || stmL >= data.length || seen.contains((int) (long) stmL)) {
                    throw new PdfException("bad /XRefStm");
                }
                int stm = (int) (long) stmL;
                seen.add(stm);
                Section x = readSection(data, stm, bare);
                if (!x.isStream) throw new PdfException("/XRefStm is not an xref stream");
                for (Map.Entry<Integer, XrefEntry> e : x.entries.entrySet()) {
                    XrefEntry t = merged.get(e.getKey());
                    if (t == null) merged.put(e.getKey(), e.getValue());
                    else if (!t.same(e.getValue())) throw new PdfException("/XRefStm conflicts with the xref table");
                }
                stmFree = new HashSet<>();
                for (int k : x.hidden) if (!merged.containsKey(k)) stmFree.add(k);
            }
            for (int k : merged.keySet()) if (stmFreeAbove.contains(k)) throw new PdfException("/XRefStm free row hides an older object");
            for (Map.Entry<Integer, XrefEntry> e : merged.entrySet()) {
                if (!hidden.contains(e.getKey())) entries.putIfAbsent(e.getKey(), e.getValue());
            }
            hidden.addAll(sec.hidden);
            for (int k : stmFree) if (!entries.containsKey(k) && !hidden.contains(k)) stmFreeAbove.add(k);
            hidden.addAll(stmFree);
            Long prev = sec.dict.get("Prev").asLong();
            offset = prev == null ? null : (int) (long) prev;
        }
        if (first == null) throw new PdfException("no xref");
        // The checks above are the mobile readers'; this reader also has the validator itself (same jar): a hybrid file
        // is signed only when the validator's xref view of it opens (xref stream shape and decoding, chain, /Size), so
        // the signed output cannot fail there — "signed but invalid".
        if (hybrid && !Engine.xrefViewOk(data)) throw new PdfException("hybrid xref rejected by the validator");
        PdfReader r = new PdfReader(data, version, first.dict, sx, first.isStream, entries);
        r.work = bare.work;
        return r;
    }

    static String headerVersion(byte[] b) {
        int limit = Math.min(b.length, 1024);
        int at = indexOf(b, Text.latin1("%PDF-"), 0, limit);
        if (at < 0) return "";
        int i = at + 5;
        StringBuilder sb = new StringBuilder();
        while (i < limit && ((b[i] >= '0' && b[i] <= '9') || b[i] == '.')) sb.append((char) b[i++]);
        return sb.toString();
    }

    static Integer findStartXref(byte[] b) {
        byte[] key = Text.latin1("startxref");
        int from = Math.max(0, b.length - 2048);
        for (int i = b.length - key.length; i >= from; i--) {
            if (regionEquals(b, i, key)) return PdfLexer.toInt(new PdfLexer(b, i + key.length).word());
        }
        return null;
    }

    static int indexOf(byte[] b, byte[] key, int from) {
        return indexOf(b, key, from, b.length);
    }

    static int indexOf(byte[] b, byte[] key, int from, int to) {
        for (int i = Math.max(from, 0); i + key.length <= to; i++) {
            if (regionEquals(b, i, key)) return i;
        }
        return -1;
    }

    private static boolean regionEquals(byte[] b, int at, byte[] key) {
        if (at < 0 || at + key.length > b.length) return false;
        for (int k = 0; k < key.length; k++) if (b[at + k] != key[k]) return false;
        return true;
    }

    private static Section readSection(byte[] b, int off, PdfReader bare) {
        PdfLexer lx = new PdfLexer(b, off);
        lx.skipWhite();
        Object[] pw = lx.peekWord(lx.pos);
        if (pw != null && pw[0].equals("xref")) {
            lx.pos = (Integer) pw[1];
            Map<Integer, XrefEntry> out = new HashMap<>();
            while (true) {
                lx.skipWhite();
                Object[] w2 = lx.peekWord(lx.pos);
                if (w2 == null) throw new PdfException("bad xref table");
                if (w2[0].equals("trailer")) {
                    lx.word();
                    break;
                }
                Integer start = PdfLexer.toInt(lx.word());
                Integer count = PdfLexer.toInt(lx.word());
                if (start == null || count == null || count < 0 || count >= (1 << 23)) throw new PdfException("bad xref subsection");
                for (int k = 0; k < count; k++) {
                    Integer o = PdfLexer.toInt(lx.word());
                    Integer g = PdfLexer.toInt(lx.word());
                    String t = lx.word();
                    if (o == null || g == null || t == null) throw new PdfException("bad xref entry");
                    int id = start + k;
                    if (t.equals("n") && !out.containsKey(id) && o > 0) out.put(id, XrefEntry.offset(o, g));
                }
            }
            PdfObj tr = lx.parseObject();
            if (!(tr instanceof PdfObj.Dict)) throw new PdfException("bad trailer");
            return new Section(((PdfObj.Dict) tr).d(), false, out, Collections.emptySet());
        }
        PdfObj obj = bare.parseIndirect(off, null);
        if (!(obj instanceof PdfObj.Stream) || !"XRef".equals(((PdfObj.Stream) obj).d().get("Type").name())) {
            throw new PdfException("xref stream expected");
        }
        PdfDict d = ((PdfObj.Stream) obj).d();
        List<PdfObj> wa = d.get("W").array();
        Long size = d.get("Size").asLong();
        List<Integer> w = null;
        if (wa != null) {
            w = new ArrayList<>();
            for (PdfObj x : wa) {
                Long v = x.asLong();
                if (v != null) w.add((int) (long) v);
            }
        }
        boolean badW = w == null || w.size() != 3;
        if (!badW) for (int x : w) if (x < 0 || x > 8) badW = true;
        if (badW || size == null) throw new PdfException("bad xref stream");
        List<Integer> index = new ArrayList<>();
        List<PdfObj> ia = d.get("Index").array();
        if (ia != null) {
            for (PdfObj x : ia) {
                Long v = x.asLong();
                if (v != null) index.add((int) (long) v);
            }
        } else {
            index.add(0);
            index.add((int) (long) size);
        }
        if (index.size() % 2 != 0) index.remove(index.size() - 1);
        int rowLen = w.get(0) + w.get(1) + w.get(2);
        if (rowLen <= 0) throw new PdfException("bad xref stream /W");
        long need = 0;
        for (int pair = 0; pair < index.size(); pair += 2) need += (long) rowLen * Math.max(0, index.get(pair + 1));
        // Go reads exactly the rows /Index names (pdf read.go:416-420): a malformed PNG-Up row within them is an error.
        byte[] raw = bare.decodedStream(obj, need);
        Map<Integer, XrefEntry> out = new HashMap<>();
        Set<Integer> hidden = new HashSet<>();
        int[] p = {0};
        for (int pair = 0; pair < index.size(); pair += 2) {
            int start = index.get(pair);
            int count = index.get(pair + 1);
            for (int k = 0; k < count; k++) {
                // Go readXrefStreamData (pdf read.go:416-420): io.ReadFull of every row the /Index names — short data
                // fails the reader instead of a partial table.
                if (p[0] + rowLen > raw.length) throw new PdfException("error reading xref stream: EOF");
                int type = field(raw, p, w.get(0), 1);
                int f2 = field(raw, p, w.get(1), 0);
                int f3 = field(raw, p, w.get(2), 0);
                long id64 = (long) start + k;
                // PRECHECKS #2b caps /Size at 2^21: a valid id is below it. A hostile /Index count (e.g. [0 67108864]
                // over a small zlib bomb) would otherwise allocate one map entry per row.
                if (id64 < 0 || id64 >= Structure.MAX_XREF_SIZE) continue;
                int id = (int) id64;
                if (out.containsKey(id) || hidden.contains(id)) continue;
                if (type == 0) {
                    hidden.add(id);
                } else if (type == 1) {
                    if (f2 > 0) out.put(id, XrefEntry.offset(f2, f3));
                    else hidden.add(id);
                } else if (type == 2) {
                    out.put(id, XrefEntry.inStream(f2, f3));
                }
                // Go leaves an unknown type empty: a later row or an older section may fill it.
            }
        }
        return new Section(d, true, out, hidden);
    }

    private static int field(byte[] raw, int[] p, int n, int def) {
        if (n <= 0) return def;
        int v = 0;
        for (int k = 0; k < n; k++) v = (v << 8) | (raw[p[0]++] & 0xff);
        return v;
    }

    private static boolean endstreamFollows(byte[] b, int p) {
        return "endstream".equals(new PdfLexer(b, p).word());
    }

    static byte[] inflate(byte[] input) {
        return inflate(input, 64 << 20);
    }

    static byte[] inflate(byte[] input, int limit) {
        Inflater inf = new Inflater();
        try {
            inf.setInput(input);
            ByteArrayOutputStream out = new ByteArrayOutputStream(input.length * 2);
            byte[] buf = new byte[64 << 10];
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break; // truncated: keep what we have
                out.write(buf, 0, n);
                if (out.size() > limit) throw new PdfException("FlateDecode output too large");
            }
            return out.toByteArray();
        } catch (DataFormatException e) {
            throw new PdfException("FlateDecode failed");
        } finally {
            inf.end();
        }
    }

    /**
     * The FlateDecode predictor exactly as the Go library (gerege-systems/pdf applyFilter, pngUpReader) and this SDK's
     * validator reader (DReader.applyFilter) apply it, so every reader resolves the same xref / object-stream bytes:
     * /Predictor absent or null → none; /Predictor 12 → PNG Up over rows of 1 + /Columns bytes (/Colors and
     * /BitsPerComponent ignored, as Go does); a row whose tag is not 2, or a trailing partial row, is an error when the
     * caller needs bytes from it on ([need]; Go pngUpReader), else the prefix before it; any other /Predictor (1 included)
     * → PdfException (Go panics → PDF_INVALID). /Columns: a direct integer (else 0), 0…the data length (no allocation beyond
     * the data; the structure pre-check caps it at 2^20, xref streams 64). Before corpus v16 this reader also applied
     * /Colors, /BitsPerComponent and every PNG row type — another xref table than Go's for `/Colors 2`.
     */
    private static byte[] unpredict(byte[] data, PdfDict p, long need) {
        PdfObj pr = p.get("Predictor");
        if (pr.isNull()) return data;
        if (!(pr instanceof PdfObj.Int) || ((PdfObj.Int) pr).v() != 12) throw new Unsupported("unsupported predictor");
        PdfObj cl = p.get("Columns");
        long columns = cl instanceof PdfObj.Int ? ((PdfObj.Int) cl).v() : 0;
        if (columns < 0 || columns > data.length) throw new PdfException("bad Columns");
        int row = (int) (1 + columns);
        byte[] hist = new byte[row];
        int rows = data.length / row;
        byte[] res = new byte[(int) (rows * columns)];
        for (int r = 0; r < rows; r++) {
            if (data[r * row] != 2) {
                // Go pngUpReader.Read (pdf read.go:1029-1030): "malformed PNG-Up encoding" — an error for a reader that
                // needs bytes at or past this row; the decoded prefix stays readable before it.
                if (r * columns < need) throw new PdfException("malformed PNG-Up encoding");
                return Arrays.copyOf(res, (int) (r * columns));
            }
            for (int i = 0; i < row; i++) hist[i] = (byte) (hist[i] + data[r * row + i]);
            System.arraycopy(hist, 1, res, (int) (r * columns), (int) columns);
        }
        // a trailing partial row: io.ReadFull → ErrUnexpectedEOF (read.go:1025-1027)
        if (data.length % row != 0 && res.length < need) throw new PdfException("PNG-Up: unexpected EOF");
        return res;
    }

    /** The object a reference points to; [PdfObj.NULL] when it does not exist (§7.3.10). */
    PdfObj obj(PdfRef ref) {
        PdfObj hit = cache.get(ref);
        if (hit != null) return hit;
        XrefEntry entry = xref.get(ref.id());
        if (entry == null) return PdfObj.NULL;
        // A stream's /Length (or its object stream) may refer back to an object still being parsed — `3 0 obj
        // <</Length 3 0 R>>` recursed until StackOverflowError (an Error, past every catch). Re-entry and deep chains
        // fail as PdfException instead (the /Length lookup then falls back to scanning for endstream, like Go's lazy one).
        if (loading.size() >= MAX_LOADING || !loading.add(ref)) throw new PdfException("object " + ref.id() + " refers to itself");
        PdfObj o;
        try {
            if (!entry.compressed) {
                if (entry.gen != ref.gen()) return PdfObj.NULL;
                o = parseIndirect(entry.off, ref.id());
            } else {
                if (ref.gen() != 0) return PdfObj.NULL;
                o = objectFromStream(entry.stream, entry.index, ref.id());
            }
        } finally {
            loading.remove(ref);
        }
        cache.put(ref, o);
        return o;
    }

    /** Follows references (bounded). */
    PdfObj resolve(PdfObj o) {
        PdfObj cur = o;
        int n = 0;
        while (cur instanceof PdfObj.Ref) {
            if (++n >= 16) throw new PdfException("reference loop");
            cur = obj(((PdfObj.Ref) cur).r());
        }
        return cur;
    }

    PdfObj get(PdfDict d, String key) {
        return resolve(d.get(key));
    }

    PdfObj parseIndirect(int off, Integer id) {
        if (off < 0 || off >= bytes.length) throw new PdfException("object offset out of range");
        PdfLexer lx = new PdfLexer(bytes, off);
        Integer n = PdfLexer.toInt(lx.word());
        if (n == null || PdfLexer.toInt(lx.word()) == null) throw new PdfException("bad object header at " + off);
        if (id != null && !n.equals(id)) throw new PdfException("object " + id + " not at its xref offset");
        lx.expect("obj");
        PdfObj o = lx.parseObject();
        if (!(o instanceof PdfObj.Dict)) return o;
        PdfDict d = ((PdfObj.Dict) o).d();
        lx.skipWhite();
        Object[] pw = lx.peekWord(lx.pos);
        if (pw == null || !pw[0].equals("stream")) return o;
        int start = (Integer) pw[1];
        if (start < bytes.length && bytes[start] == 0x0D) start++;
        if (start < bytes.length && bytes[start] == 0x0A) start++;
        int length = -1;
        PdfObj lenObj = d.get("Length");
        Long direct = lenObj.asLong();
        if (direct != null) {
            length = (int) (long) direct;
        } else if (lenObj instanceof PdfObj.Ref) {
            try {
                Long v = resolve(lenObj).asLong();
                if (v != null) length = (int) (long) v;
            } catch (WorkLimit e) {
                throw e;
            } catch (Exception e) {
                // fall back to scanning for endstream
            }
        }
        if (length >= 0 && (long) start + length <= bytes.length && endstreamFollows(bytes, start + length)) {
            return new PdfObj.Stream(d, start, start + length);
        }
        int r = nextEndstream(start);
        if (r < 0) throw new PdfException("endstream not found");
        int e = r;
        if (e > start && bytes[e - 1] == 0x0A) e--;
        if (e > start && bytes[e - 1] == 0x0D) e--;
        return new PdfObj.Stream(d, start, e);
    }

    /**
     * indexOf(bytes, "endstream", from) through an index built once per reader: every stream object without a usable
     * /Length used to scan to the next "endstream" — a document of many such streams ahead of one final "endstream" was
     * quadratic in its size (the signing pre-scan reads every object).
     */
    private int nextEndstream(int from) {
        if (endstreams == null) {
            byte[] key = Text.latin1("endstream");
            int[] pos = new int[16];
            int n = 0;
            for (int i = indexOf(bytes, key, 0); i >= 0; i = indexOf(bytes, key, i + 1)) {
                if (n == pos.length) pos = Arrays.copyOf(pos, n * 2);
                pos[n++] = i;
            }
            endstreams = Arrays.copyOf(pos, n);
        }
        int lo = 0;
        int hi = endstreams.length;
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            if (endstreams[mid] < from) lo = mid + 1;
            else hi = mid;
        }
        return lo < endstreams.length ? endstreams[lo] : -1;
    }

    /**
     * The dictionary of object [id] at [off] without resolving anything (no /Length lookup) and whether a stream follows
     * — for the object-stream graph check ([Structure]). null when it does not parse. Returns {PdfDict, Boolean}.
     */
    Object[] rawHeader(int off, int id) {
        try {
            if (off < 0 || off >= bytes.length) return null;
            PdfLexer lx = new PdfLexer(bytes, off);
            Integer n = PdfLexer.toInt(lx.word());
            if (n == null || n != id || PdfLexer.toInt(lx.word()) == null) return null;
            lx.expect("obj");
            PdfObj o = lx.parseObject();
            if (!(o instanceof PdfObj.Dict)) return null;
            lx.skipWhite();
            Object[] pw = lx.peekWord(lx.pos);
            return new Object[] {((PdfObj.Dict) o).d(), pw != null && pw[0].equals("stream")};
        } catch (Exception e) {
            return null;
        }
    }

    private PdfObj objectFromStream(int stm, int index, int id) {
        ObjStm entry = objStmCache.get(stm);
        if (entry == null) {
            PdfObj s = obj(new PdfRef(stm, 0));
            PdfDict sd = s.dict();
            Long n = sd == null ? null : sd.get("N").asLong();
            Long first = sd == null ? null : sd.get("First").asLong();
            if (!(s instanceof PdfObj.Stream) || !"ObjStm".equals(sd.get("Type").name()) || n == null || first == null || n < 0
                || n >= (1 << 20)) {
                throw new PdfException("bad object stream " + stm);
            }
            byte[] data = decodedStream(s);
            PdfLexer lx = new PdfLexer(data);
            List<int[]> offsets = new ArrayList<>();
            // Go: `id, _ := readToken().(int64)` per pair — a non-integer (or out-of-range) token is 0, also a delimiter,
            // string or name token (`headerToken`), and the header scan stops at the end of the data or at a token Go's
            // lexer rejects. Structure.check (checkObjStmIds) has rejected any header whose pair at an xref index is
            // missing or names another object.
            for (long k = 0; k < n; k++) {
                String w1 = lx.headerToken();
                if (w1 == null) break;
                String w2 = lx.headerToken();
                if (w2 == null) break;
                Integer oid = PdfLexer.toInt(w1);
                Integer o = PdfLexer.toInt(w2);
                offsets.add(new int[] {oid == null ? 0 : oid, o == null ? 0 : o});
            }
            if (first < 0 || first > data.length) throw new PdfException("bad object stream /First " + stm);
            entry = new ObjStm((int) (long) first, offsets, data);
            objStmCache.put(stm, entry);
        }
        if (index < 0 || index >= entry.offsets.size() || entry.offsets.get(index)[0] != id) {
            throw new PdfException("object " + id + " not in object stream " + stm);
        }
        // /First + the header offset in long arithmetic: a negative or past-the-data position is an error (no int wrap)
        long at = (long) entry.first + entry.offsets.get(index)[1];
        if (at < 0 || at >= entry.data.length) throw new PdfException("object " + id + " offset out of object stream " + stm);
        return new PdfLexer(entry.data, (int) at).parseObject();
    }

    /** The stream's filters (resolved) — Go Value.Reader's switch on /Filter's kind. */
    private List<PdfObj> filters(PdfObj.Stream st) {
        PdfObj f = resolve(st.d().get("Filter"));
        if (f.isNull()) return Collections.emptyList();
        if (f instanceof PdfObj.Name) return Collections.singletonList(f);
        if (f instanceof PdfObj.Arr) return ((PdfObj.Arr) f).items();
        throw new Unsupported("unsupported /Filter");
    }

    /**
     * The parameter dictionary of filter [i] exactly as Go passes it: a single-name /Filter gets /DecodeParms itself, an
     * array /Filter gets /DecodeParms[i] — and Key / Index on the other shape is null (a name filter with an ARRAY of
     * parameters, or a filter array with ONE dictionary, has no predictor). null = no parameters.
     */
    private PdfDict param(PdfObj.Stream st, boolean arrayFilter, int i) {
        PdfObj pa = resolve(st.d().get("DecodeParms"));
        if (!arrayFilter) return pa instanceof PdfObj.Arr ? null : pa.dict();
        if (!(pa instanceof PdfObj.Arr)) return null;
        List<PdfObj> items = ((PdfObj.Arr) pa).items();
        return i < items.size() ? resolve(items.get(i)).dict() : null;
    }

    /** Go applyFilter's setup for one filter: FlateDecode only; zlib.NewReader's header checks; /Predictor null or 12. */
    private static void filterSetup(String name, byte[] input, PdfDict param) {
        if (!"FlateDecode".equals(name)) throw new Unsupported("unknown filter " + name);
        if (input.length < 2) throw new Unsupported("zlib: no header");
        int cmf = input[0] & 0xff;
        int flg = input[1] & 0xff;
        if ((cmf & 0x0f) != 8 || (cmf >> 4) > 7 || ((cmf << 8) | flg) % 31 != 0) throw new Unsupported("zlib: invalid header");
        if ((flg & 0x20) != 0) throw new Unsupported("zlib: invalid dictionary");
        if (param == null) return;
        PdfObj pr = param.get("Predictor");
        if (!pr.isNull() && !(pr instanceof PdfObj.Int && ((PdfObj.Int) pr).v() == 12)) throw new Unsupported("unsupported predictor");
    }

    /**
     * Go {@code io.ReadAll(io.LimitReader(v.Reader(), limit))} (core.AppendDSS's old-DSS re-read): at most [limit] decoded
     * bytes — the last filter is inflated only that far, so a stream that decodes to more is read as its first [limit]
     * bytes, not inflated whole. Setup failures → {@link Unsupported} (Go panics); data that ends early, is corrupt or fails
     * its checksum before [limit] bytes → {@link PdfException} (Go: a read error).
     */
    byte[] readPrefix(PdfObj s, int limit) {
        if (!(s instanceof PdfObj.Stream)) throw new Unsupported("stream not present");
        PdfObj.Stream st = (PdfObj.Stream) s;
        List<PdfObj> fs = filters(st);
        boolean arrayFilter = resolve(st.d().get("Filter")) instanceof PdfObj.Arr;
        charge((long) st.end() - st.start());
        byte[] data = Arrays.copyOfRange(bytes, st.start(), st.end());
        for (int i = 0; i < fs.size(); i++) {
            PdfDict pd = param(st, arrayFilter, i);
            filterSetup(fs.get(i).name(), data, pd);
            boolean predicted = pd != null && !pd.get("Predictor").isNull();
            data = i == fs.size() - 1 && !predicted ? inflateExact(data, limit) : inflate(data);
            charge(data.length);
            if (predicted) data = unpredict(data, pd, limit);
        }
        return data.length > limit ? Arrays.copyOf(data, limit) : data;
    }

    /** zlib inflate of [input] to its end or to [limit] output bytes (then stop); truncated / corrupt → PdfException. */
    private static byte[] inflateExact(byte[] input, int limit) {
        Inflater inf = new Inflater();
        try {
            inf.setInput(input);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[64 << 10];
            while (!inf.finished()) {
                int n = inf.inflate(buf, 0, Math.min(buf.length, limit - out.size() + 1));
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) throw new PdfException("FlateDecode: unexpected EOF");
                out.write(buf, 0, n);
                if (out.size() >= limit) return Arrays.copyOf(out.toByteArray(), limit);
            }
            return out.toByteArray();
        } catch (DataFormatException e) {
            throw new PdfException("FlateDecode failed");
        } finally {
            inf.end();
        }
    }

    /** Decoded data of a stream (FlateDecode with PNG predictors, or unfiltered). */
    byte[] decodedStream(PdfObj s) {
        return decodedStream(s, 0);
    }

    /** {@link #decodedStream(PdfObj)}; a malformed PNG-Up row within the first [need] decoded bytes is an error. */
    byte[] decodedStream(PdfObj s, long need) {
        if (!(s instanceof PdfObj.Stream)) throw new PdfException("not a stream");
        PdfObj.Stream st = (PdfObj.Stream) s;
        charge((long) st.end() - st.start());
        byte[] data = Arrays.copyOfRange(bytes, st.start(), st.end());
        List<PdfObj> fs = filters(st);
        boolean arrayFilter = resolve(st.d().get("Filter")) instanceof PdfObj.Arr;
        // Go's library: FlateDecode only (not the /Fl abbreviation), parameters by Go's /Filter–/DecodeParms shape rule.
        for (int i = 0; i < fs.size(); i++) {
            PdfDict pd = param(st, arrayFilter, i);
            filterSetup(fs.get(i).name(), data, pd);
            data = inflate(data);
            charge(data.length);
            if (pd != null && !pd.get("Predictor").isNull()) data = unpredict(data, pd, i == fs.size() - 1 ? need : Long.MAX_VALUE);
        }
        return data;
    }
}
