package mn.eidmongolia.eid.pades;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import mn.eidmongolia.eid.internal.Text;

/**
 * PRECHECKS #2a / #2b — Go reference `validate.CheckStructure` (nesting.go + objstm.go, incl. the 2026-11-04 ObjStm
 * hardening and the corpus-v14 rules), run before any PDF parsing: array/dictionary nesting > 256 from every point where
 * a reader may start an object (after the `obj` / `trailer` keywords, at every offset of a /Type /ObjStm header), a
 * read/inflate budget (32 MiB of inflated object + xref streams), top-level /Size > 2 097 152, > 128 xref sections,
 * xref-stream /W (0…8, row width > 0) and /Index (≤ 2^21) bounds, ≤ 2^21 xref-stream rows in total, one filter on an
 * xref stream, the object-stream lookup work bounds (corpus v16: Σ pairs² ≤ 2^25, weighted decode work ≤ 2^33, Σ pairs ×
 * max(decoded, compressed) ≤ 2^30), predictor /Columns caps on every stream (corpus v16), and the object-stream graph
 * (an xref-referenced /Type /ObjStm container with /Extends is rejected). One layer of defence — it does not make
 * untrusted PDF parsing safe on its own.
 */
final class Structure {
    static final class Failure extends Exception {
        Failure() {
            super("PDF structure nested too deep or too complex");
        }
    }

    static final int MAX_NESTING = 256;
    private static final int SCAN_FACTOR = 16; // read budget = 16 × len(doc) + 1 MiB
    private static final int MAX_OBJSTM_BYTES = 32 << 20; // all inflated object streams together (zip bomb)
    static final long MAX_XREF_SIZE = 1L << 21;
    private static final int MAX_OBJSTM_CHAIN = 64;
    /** Go maxXrefSections: xref sections = dictionaries after `trailer` + top-level /Type /XRef dictionaries. */
    static final int MAX_XREF_SECTIONS = 128;
    /**
     * Go maxObjStmWork (corpus v16): Σ over object streams of posSum + 32 × ⌊posSum / n⌋ × c — the bytes the Go reader
     * decodes to reach each member (posSum = Σ min(First + offset, n)), compressed bytes weighted 32 (literal-heavy data
     * decodes far slower per byte than long matches). n = decoded length, c = compressed length (0 when unfiltered).
     */
    static final long MAX_OBJSTM_WORK = 1L << 33;
    /** Go maxObjStmPairReads: Σ (header pairs read)² — header tokenisation; one object stream holds ≤ 5 792 members. */
    static final long MAX_OBJSTM_PAIR_READS = 1L << 25;
    /** Go objStmCompressedWeight. */
    static final long OBJSTM_COMPRESSED_WEIGHT = 32;
    /** Go maxObjStmPass: Σ pairs × max(n, c) — one pass over every member in the Go SDK's per-operation budget (v14's 2^30). */
    static final long MAX_OBJSTM_PASS = 1L << 30;
    /** Go maxPredictorColumns: an xref stream's /DecodeParms /Columns (a row is one xref row, ≤ 24 bytes). */
    static final long MAX_PREDICTOR_COLUMNS = 64;
    /** Go maxStreamColumns: any other stream's /DecodeParms /Columns (an image width; the reader allocates 1 + Columns). */
    static final long MAX_STREAM_COLUMNS = 1L << 20;

    private Structure() {
    }

    static void check(byte[] doc) throws Failure {
        Scan s = new Scan((int) Math.min(Integer.MAX_VALUE, (long) SCAN_FACTOR * doc.length + (1 << 20)), MAX_OBJSTM_BYTES);
        for (String kws : new String[] {"obj", "trailer"}) {
            byte[] kw = Text.latin1(kws);
            int k = 0;
            while (true) {
                int at = PdfReader.indexOf(doc, kw, k);
                if (at < 0) break;
                int end = at + kw.length;
                k = end;
                // The keyword stands alone (`endobj`, `objx` are other keywords).
                if (at > 0 && !isSpace(doc[at - 1]) && !isDelim(doc[at - 1])) continue;
                if (end < doc.length && !isSpace(doc[end]) && !isDelim(doc[end])) continue;
                s.fromTrailer = kws.equals("trailer");
                s.obj(doc, doc.length, end, true);
            }
        }
        if (s.bigSize || s.sections > MAX_XREF_SECTIONS || s.xrefEntries > MAX_XREF_SIZE) throw new Failure();
        checkObjStmGraph(doc);
        checkObjStmIds(doc);
    }

    /**
     * Go `validate.checkObjStmIDs` (PRECHECKS #2b): Go's PDF library takes the FIRST object-stream header pair whose
     * uint32 id matches the object number, this reader the pair at the xref index — a header could make Go's prepare sign
     * another object than this SDK (and an index-based viewer) reads. For every object stream named by an xref entry,
     * checked in the order of its first member's object number, fail-closed when an integer header id is &lt; 0, ≥ 2^21 or
     * not a long, appears twice, or an xref entry (object n, index i) has no header pair i or pair i's id ≠ n. The header
     * is read like the Go library ({@link PdfLexer#headerToken}, at most /N pairs — /N an integer, else 0); a container
     * that cannot be read (not a /Type /ObjStm stream, undecodable, &gt; 32 MiB decoded) is skipped. An encrypted document
     * (trailer /Encrypt) is skipped too: this reader does not decrypt (the Go library does and checks the plaintext), and
     * every operation rejects it as PDF_ENCRYPTED by the same test.
     */
    static void checkObjStmIds(byte[] doc) throws Failure {
        PdfReader r;
        try {
            r = PdfReader.open(doc);
        } catch (PdfReader.WorkLimit e) {
            throw new Failure(); // the reader's work limit is not "unreadable" (Go: LimitError → ErrStructure)
        } catch (Exception e) {
            return;
        }
        if (!r.trailer.get("Encrypt").isNull()) return;
        Map<Integer, List<int[]>> members = new LinkedHashMap<>();
        for (int id : r.objectIds()) {
            PdfReader.XrefEntry e = r.xref.get(id);
            if (!e.compressed) continue;
            members.computeIfAbsent(e.stream, k -> new ArrayList<>()).add(new int[] {id, e.index});
        }
        for (Map.Entry<Integer, List<int[]>> m : members.entrySet()) {
            PdfReader.XrefEntry c = r.xref.get(m.getKey());
            if (c == null || c.compressed || c.gen != 0) continue;
            List<Integer> ids = objStmHeaderIds(r, m.getKey());
            if (ids == null) continue;
            for (int[] mi : m.getValue()) {
                if (mi[1] < 0 || mi[1] >= ids.size() || ids.get(mi[1]) != mi[0]) throw new Failure();
            }
        }
    }

    /** The ids of object stream {@code stm}'s header pairs as Go's library reads them (non-integer → 0); null when unreadable. */
    private static List<Integer> objStmHeaderIds(PdfReader r, int stm) throws Failure {
        byte[] data;
        long n;
        try {
            PdfObj s = r.obj(new PdfRef(stm, 0));
            if (!(s instanceof PdfObj.Stream)) return null;
            PdfDict sd = s.dict();
            if (!"ObjStm".equals(r.get(sd, "Type").name())) return null;
            PdfObj nObj = r.get(sd, "N");
            n = nObj instanceof PdfObj.Int ? ((PdfObj.Int) nObj).v() : 0;
            data = r.decodedStream(s);
        } catch (PdfReader.WorkLimit e) {
            throw new Failure(); // fail closed on the work limit (Go checkObjStmIDsWith, corpus v16)
        } catch (Exception e) {
            return null;
        }
        if (data.length > MAX_OBJSTM_BYTES) return null;
        PdfLexer lx = new PdfLexer(data);
        List<Integer> ids = new ArrayList<>();
        Set<Long> seen = new HashSet<>();
        for (long i = 0; i < n; i++) {
            String tok = lx.headerToken();
            if (tok == null) break;
            int id = 0;
            if (isIntegerToken(tok)) {
                Long v = PdfLexer.toLong(tok);
                if (v == null || v < 0 || v >= MAX_XREF_SIZE || !seen.add(v)) throw new Failure();
                id = (int) (long) v;
            }
            if (lx.headerToken() == null) break; // end of data or a token the library rejects: this pair is never matched
            ids.add(id);
        }
        return ids;
    }

    /** Go library `isInteger`: optional sign, one or more digits. */
    private static boolean isIntegerToken(String s) {
        int i = !s.isEmpty() && (s.charAt(0) == '+' || s.charAt(0) == '-') ? 1 : 0;
        if (i == s.length()) return false;
        for (int k = i; k < s.length(); k++) {
            char c = s.charAt(k);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    /**
     * `/Encrypt` followed by an indirect reference (`N G R`) or a direct dictionary (`<<`) — Go regexp
     * `/Encrypt(?:\s+\d+\s+\d+\s+R|\s*<<)`; `/EncryptMetadata` does not count.
     */
    static boolean hasEncryptRef(byte[] b) {
        byte[] key = Text.latin1("/Encrypt");
        int from = 0;
        while (true) {
            int k = PdfReader.indexOf(b, key, from);
            if (k < 0) return false;
            from = k + 1;
            int q = k + key.length;
            while (ws(b, q)) q++;
            if (q + 1 < b.length && b[q] == '<' && b[q + 1] == '<') return true;
            int p = k + key.length;
            boolean ok = true;
            for (int r = 0; r < 2 && ok; r++) {
                int w = p;
                while (ws(b, p)) p++;
                int d = p;
                while (p < b.length && b[p] >= '0' && b[p] <= '9') p++;
                if (p == d || d == w) ok = false;
            }
            if (ok) {
                int w = p;
                while (ws(b, p)) p++;
                if (p > w && p < b.length && b[p] == 'R') return true;
            }
        }
    }

    private static boolean ws(byte[] b, int i) {
        if (i >= b.length) return false;
        int c = b[i];
        return c == 9 || c == 10 || c == 12 || c == 13 || c == 32;
    }

    private static boolean isSpace(byte c) {
        return c == 0 || c == 9 || c == 10 || c == 12 || c == 13 || c == 32;
    }

    // ()<>[]{}/%
    private static boolean isDelim(byte c) {
        return c == 0x28 || c == 0x29 || c == 0x3C || c == 0x3E || c == 0x5B || c == 0x5D || c == 0x7B || c == 0x7D || c == 0x2F || c == 0x25;
    }

    private enum Tok { EOF, ERR, ARR, ARR_END, DICT, DICT_END, NAME, WORD, STR }

    /** digitorus buffer.readToken (structure only) over b[0 until end]. */
    private static final class Lex {
        final byte[] b;
        final int end;
        int pos;
        String v = "";

        Lex(byte[] b, int end, int pos) {
            this.b = b;
            this.end = end;
            this.pos = pos;
        }

        Tok next() {
            while (true) {
                while (pos < end && isSpace(b[pos])) pos++;
                if (pos < end && b[pos] == '%') {
                    while (pos < end && b[pos] != '\r' && b[pos] != '\n') pos++;
                    continue;
                }
                break;
            }
            if (pos >= end) return Tok.EOF;
            int c = b[pos] & 0xff;
            pos++;
            switch (c) {
                case 0x3C:
                    if (pos < end && b[pos] == '<') {
                        pos++;
                        return Tok.DICT;
                    }
                    while (pos < end && b[pos] != '>') pos++;
                    pos++;
                    return Tok.STR;
                case 0x28: {
                    int depth = 1;
                    while (pos < end && depth > 0) {
                        switch (b[pos]) {
                            case 0x28: depth++; break;
                            case 0x29: depth--; break;
                            case 0x5C: pos++; break;
                            default: break;
                        }
                        pos++;
                    }
                    return Tok.STR;
                }
                case 0x5B:
                    return Tok.ARR;
                case 0x5D:
                    return Tok.ARR_END;
                case 0x7B:
                case 0x7D:
                    v = String.valueOf((char) c);
                    return Tok.WORD;
                case 0x2F: {
                    StringBuilder sb = new StringBuilder();
                    while (pos < end && !isDelim(b[pos]) && !isSpace(b[pos])) {
                        if (b[pos] == '#' && pos + 2 < end) {
                            int hi = Text.hexVal(b[pos + 1] & 0xff);
                            int lo = Text.hexVal(b[pos + 2] & 0xff);
                            if (hi >= 0 && lo >= 0) {
                                sb.append((char) ((hi << 4) | lo));
                                pos += 3;
                                continue;
                            }
                        }
                        sb.append((char) (b[pos] & 0xff));
                        pos++;
                    }
                    v = sb.toString();
                    return Tok.NAME;
                }
                case 0x3E:
                    if (pos < end && b[pos] == '>') {
                        pos++;
                        return Tok.DICT_END;
                    }
                    return Tok.ERR;
                case 0x29:
                    return Tok.ERR;
                default:
                    break;
            }
            int start = pos - 1;
            while (pos < end && !isDelim(b[pos]) && !isSpace(b[pos])) pos++;
            v = new String(b, start, pos - start, StandardCharsets.ISO_8859_1);
            return Tok.WORD;
        }
    }

    private static final Pattern INT_RE = Pattern.compile("^[+-]?[0-9]+$");

    /** Go `strconv.ParseInt(s, 10, 64)` succeeds. */
    private static boolean isInt(String s) {
        return INT_RE.matcher(s).matches() && PdfLexer.toLong(s) != null;
    }

    /** Go `v, _ := strconv.ParseInt(s, 10, 64)`: syntax error → 0, out of range → ±MaxInt64. */
    private static long parseInt64(String s) {
        if (!INT_RE.matcher(s).matches()) return 0;
        Long v = PdfLexer.toLong(s);
        if (v != null) return v;
        return s.startsWith("-") ? Long.MIN_VALUE : Long.MAX_VALUE;
    }

    private static final class Frame {
        final boolean dict;
        boolean expectKey;
        String key = "";
        /** Completed elements of an array. */
        int n;

        Frame(boolean dict, boolean expectKey) {
            this.dict = dict;
            this.expectKey = expectKey;
        }
    }

    private static final class Info {
        String typ = "";
        String filter = "";
        int filters;
        boolean parms;
        boolean indirect;
        // /DecodeParms predictor parameters (Go objStmInfo, corpus v16), checked for every top-level dictionary:
        // parmsRef — any reference inside /DecodeParms (rejected on xref streams); parmsLibRef — a reference the reader
        // resolves (a parameter dictionary's /Predictor or /Columns); parmsElemRefs — indices of /DecodeParms array elements
        // that are references, accepted only where /Filter names an image codec (parmsElemsOK); columnsBad — a
        // /Columns that is not an integer ≥ 1; columnsMax — the largest integer /Columns.
        boolean parmsRef;
        boolean parmsLibRef;
        final List<Integer> parmsElemRefs = new ArrayList<>();
        /** Names of the /Filter array (the last duplicate key wins). */
        List<String> filterNames = new ArrayList<>();
        /** Element indices of /Filter or /DecodeParms cannot be relied on (fail closed). */
        boolean pairOdd;
        boolean columnsBad;
        long columnsMax;
        long first;
        long nCount;
        // xref stream (/Type /XRef): the integer /W and /Index values (last duplicate key wins), *Bad when an element is
        // not an integer (the reader rejects it itself — not decided here); /Size; length = a direct integer /Length (-1 none).
        List<Long> w = new ArrayList<>();
        List<Long> index = new ArrayList<>();
        boolean wBad;
        boolean indexBad;
        boolean wSet;
        boolean indexSet;
        long size;
        boolean sizeSet;
        long length = -1;

        /**
         * Every referenced element belongs to an image codec, named directly at the same /Filter index (scanners write
         * /Filter [/FlateDecode /DCTDecode] /DecodeParms [null 7 0 R]).
         */
        boolean parmsElemsOK() {
            for (int i : parmsElemRefs) {
                if (pairOdd || i >= filterNames.size() || !IMAGE_FILTERS.contains(filterNames.get(i))) return false;
            }
            return true;
        }
    }

    /**
     * Image codecs the reader (PdfReader, Go applyFilter) never decodes: it stops with "unknown filter" before looking at
     * their parameters, so no /Predictor row is allocated.
     */
    private static final Set<String> IMAGE_FILTERS = Set.of("DCTDecode", "JBIG2Decode", "CCITTFaxDecode", "JPXDecode");

    private static final Set<String> HEADER_KEYS = Set.of("Type", "Filter", "DecodeParms", "N", "First");

    private static final class Scan {
        int budget;
        int inflateLeft;
        boolean bigSize;
        /** The current top-level object follows the `trailer` keyword (set by check). */
        boolean fromTrailer;
        /** Go sections / xrefEntries / objStmWork (see the constants). */
        long sections;
        long xrefEntries;
        long objStmWork;
        long objStmPairReads;
        long objStmPass;

        Scan(int budget, int inflateLeft) {
            this.budget = budget;
            this.inflateLeft = inflateLeft;
        }

        /**
         * One reader object at [start] (a doubled `N G obj` included) in b[.. end), depth-checked; with [allowStream] a
         * top-level /Type /ObjStm dictionary's stream is inflated and its objects checked.
         */
        void obj(byte[] b, int end, int start, boolean allowStream) throws Failure {
            Lex l = new Lex(b, end, start);
            try {
                body(l, b, end, start, allowStream);
            } finally {
                budget -= l.pos - start;
            }
        }

        private void body(Lex l, byte[] b, int end, int start, boolean allowStream) throws Failure {
            List<Frame> stack = new ArrayList<>();
            Info info = new Info();
            boolean trailer = fromTrailer && allowStream;
            fromTrailer = false;
            while (true) {
                if (budget - (l.pos - start) < 0) throw new Failure();
                Tok tok = l.next();
                Frame top = stack.isEmpty() ? null : stack.get(stack.size() - 1);
                if (top != null && top.dict && top.expectKey) {
                    if (tok == Tok.DICT_END) {
                        stack.remove(stack.size() - 1);
                        if (stack.isEmpty()) {
                            if (trailer) sections++;
                            // Any stream's (and dictionary's) /DecodeParms: /Columns a direct integer 1…2^20, no reference
                            // the reader resolves — the reader may open a stream before looking at its /Type.
                            if (info.parmsLibRef || !info.parmsElemsOK() || info.columnsBad || info.columnsMax > MAX_STREAM_COLUMNS) throw new Failure();
                            if (allowStream && !trailer && info.typ.equals("XRef")) xrefStm(info);
                            if (allowStream && (info.typ.equals("ObjStm") || info.typ.equals("XRef") || info.indirect)) objStm(b, end, l, info);
                            return;
                        }
                        Frame last = stack.get(stack.size() - 1);
                        last.expectKey = last.dict;
                        last.n++;
                        continue;
                    }
                    if (tok == Tok.NAME) {
                        top.key = l.v;
                        top.expectKey = false;
                        continue;
                    }
                    return; // non-name key — the reader fails here
                }
                switch (tok) {
                    case EOF:
                    case ERR:
                    case DICT_END:
                        return;
                    case ARR:
                    case DICT:
                        if (stack.size() >= MAX_NESTING) throw new Failure();
                        if (stack.size() == 1 && stack.get(0).dict && stack.get(0).key.equals("DecodeParms")) info.parms = true;
                        if (stack.size() == 1 && stack.get(0).dict && stack.get(0).key.equals("Filter")) {
                            info.filter = ""; // the last duplicate key wins; array names are counted below
                            info.filters = 0;
                            info.filterNames = new ArrayList<>();
                        }
                        if (stack.size() == 2 && stack.get(0).dict && stack.get(0).key.equals("Filter")) info.pairOdd = true;
                        if (stack.size() == 1 && stack.get(0).dict && stack.get(0).key.equals("W")) {
                            info.w = new ArrayList<>();
                            info.wSet = true;
                            info.wBad = tok != Tok.ARR;
                        }
                        if (stack.size() == 1 && stack.get(0).dict && stack.get(0).key.equals("Index")) {
                            info.index = new ArrayList<>();
                            info.indexSet = true;
                            info.indexBad = tok != Tok.ARR;
                        }
                        if (stack.size() == 2 && stack.get(0).dict) {
                            // an array / dictionary inside /W or /Index — not an integer
                            if (stack.get(0).key.equals("W")) info.wBad = true;
                            else if (stack.get(0).key.equals("Index")) info.indexBad = true;
                        }
                        stack.add(new Frame(tok == Tok.DICT, tok == Tok.DICT));
                        continue;
                    case ARR_END:
                        if (top == null || top.dict) return;
                        stack.remove(stack.size() - 1);
                        break;
                    case WORD: {
                        boolean done = false;
                        if (isInt(l.v)) {
                            int save = l.pos;
                            String saveV = l.v;
                            if (l.next() == Tok.WORD && isInt(l.v)) {
                                Tok t3 = l.next();
                                if (t3 == Tok.WORD && l.v.equals("R")) {
                                    if (stack.size() == 1 && stack.get(0).dict && HEADER_KEYS.contains(stack.get(0).key)) info.indirect = true;
                                    int sn = stack.size();
                                    if (sn >= 2 && stack.get(0).dict && stack.get(0).key.equals("DecodeParms")) {
                                        info.parmsRef = true;
                                        Frame lf = stack.get(sn - 1);
                                        if (sn == 2 && !lf.dict) {
                                            info.parmsElemRefs.add(lf.n);
                                        } else if (lf.dict && (lf.key.equals("Predictor") || lf.key.equals("Columns"))) {
                                            info.parmsLibRef = true;
                                        }
                                    }
                                    // /Filter [6 0 R] — the reader resolves it and decodes (fail closed).
                                    if (stack.size() == 2 && stack.get(0).dict && stack.get(0).key.equals("Filter")) {
                                        info.indirect = true;
                                        info.pairOdd = true;
                                    }
                                    // a /W or /Index reference (the array or an element) — the reader does not resolve it
                                    if ((stack.size() == 1 || stack.size() == 2) && stack.get(0).dict) {
                                        if (stack.get(0).key.equals("W")) {
                                            info.wSet = true;
                                            info.wBad = true;
                                        } else if (stack.get(0).key.equals("Index")) {
                                            info.indexSet = true;
                                            info.indexBad = true;
                                        }
                                    }
                                    done = true; // a reference = one value
                                } else if (t3 == Tok.WORD && l.v.equals("obj")) {
                                    if (!stack.isEmpty() && stack.get(0).dict
                                        && (stack.get(0).key.equals("Filter") || stack.get(0).key.equals("DecodeParms"))) {
                                        info.pairOdd = true;
                                    }
                                    continue; // doubled `N G obj` — the next value continues this object
                                }
                            }
                            if (!done) {
                                l.pos = save;
                                l.v = saveV;
                            }
                        }
                        if (!done) noteScalar(stack, info, tok, l.v);
                        break;
                    }
                    case NAME:
                    case STR:
                        noteScalar(stack, info, tok, l.v);
                        break;
                    default:
                        break;
                }
                if (stack.isEmpty()) return;
                Frame last = stack.get(stack.size() - 1);
                if (last.dict) last.expectKey = true;
                else last.n++;
            }
        }

        private void noteScalar(List<Frame> stack, Info info, Tok tok, String v) {
            int depth = stack.size();
            if (depth >= 2 && stack.get(0).dict && stack.get(0).key.equals("DecodeParms") && stack.get(depth - 1).dict
                && stack.get(depth - 1).key.equals("Columns")) {
                // Go: strconv.ParseInt(val, 10, 64) on the token text; a non-word, a syntax / range error or < 1 is bad.
                if (tok != Tok.WORD || !isInt(v) || parseInt64(v) < 1) info.columnsBad = true;
                else info.columnsMax = Math.max(info.columnsMax, parseInt64(v));
            }
            if (stack.size() == 1 && stack.get(0).dict) {
                switch (stack.get(0).key) {
                    case "Type":
                        if (tok == Tok.NAME) info.typ = v;
                        break;
                    case "Filter":
                        info.filterNames = new ArrayList<>();
                        if (tok == Tok.NAME) {
                            info.filter = v;
                            info.filters = 1;
                        } else {
                            info.filter = ""; // null → read unfiltered; the last duplicate key wins
                            info.filters = 0;
                        }
                        break;
                    case "DecodeParms":
                        if (!(tok == Tok.WORD && v.equals("null"))) info.parms = true;
                        break;
                    case "N":
                        info.nCount = parseInt64(v);
                        break;
                    case "Size": {
                        boolean ok = tok == Tok.WORD && isInt(v);
                        if (ok && parseInt64(v) > MAX_XREF_SIZE) bigSize = true;
                        info.size = parseInt64(v);
                        info.sizeSet = ok;
                        break;
                    }
                    case "First":
                        info.first = parseInt64(v);
                        break;
                    case "Length":
                        info.length = -1;
                        if (tok == Tok.WORD && isInt(v) && parseInt64(v) >= 0) info.length = parseInt64(v);
                        break;
                    case "W":
                        info.w = new ArrayList<>();
                        info.wSet = true;
                        info.wBad = true;
                        break;
                    case "Index":
                        info.index = new ArrayList<>();
                        info.indexSet = true;
                        info.indexBad = true;
                        break;
                    default:
                        break;
                }
            } else if (stack.size() == 2 && stack.get(0).dict && stack.get(0).key.equals("Filter") && !stack.get(1).dict && tok == Tok.NAME) {
                info.filter = v;
                info.filters++;
                info.filterNames.add(v);
            } else if (stack.size() == 2 && stack.get(0).dict && stack.get(0).key.equals("Filter")) {
                info.pairOdd = true;
            } else if (stack.size() == 2 && stack.get(0).dict && stack.get(0).key.equals("DecodeParms") && !stack.get(1).dict
                && !(tok == Tok.WORD && v.equals("null"))) {
                info.pairOdd = true;
            } else if (stack.size() == 2 && stack.get(0).dict && !stack.get(1).dict && (stack.get(0).key.equals("W") || stack.get(0).key.equals("Index"))) {
                boolean ok = tok == Tok.WORD && isInt(v);
                long n = ok ? parseInt64(v) : 0;
                if (stack.get(0).key.equals("W")) {
                    info.w.add(n);
                    info.wBad |= !ok;
                } else {
                    info.index.add(n);
                    info.indexBad |= !ok;
                }
            }
        }

        /**
         * Go xrefStm: one xref section; each /W entry 0…8 with a row width > 0; each /Index pair start, count ≥ 0 and
         * start + count ≤ 2^21; the rows of all xref streams (/Index counts, else /Size) ≤ 2^21. A non-integer / short /W
         * or /Index is left to the reader.
         */
        private void xrefStm(Info info) throws Failure {
            sections++;
            if (info.wSet && !info.wBad && info.w.size() >= 3) {
                long row = 0;
                for (long w : info.w) {
                    if (w < 0 || w > 8) throw new Failure();
                    row += w;
                }
                if (row == 0) throw new Failure();
            }
            if (info.indexSet && !info.indexBad && info.index.size() % 2 == 0) {
                for (int i = 0; i < info.index.size(); i += 2) {
                    long start = info.index.get(i);
                    long n = info.index.get(i + 1);
                    if (start < 0 || n < 0 || start > MAX_XREF_SIZE || n > MAX_XREF_SIZE - start) throw new Failure();
                    xrefEntries += n;
                }
            } else if (!info.indexSet && info.sizeSet && info.size >= 0) {
                xrefEntries += Math.min(info.size, MAX_XREF_SIZE + 1);
            }
            if (xrefEntries > MAX_XREF_SIZE) throw new Failure();
        }

        /**
         * Go xrefData: an xref stream with more than one filter → failure; a FlateDecode one is inflated (size only, the
         * predictor is not applied) and charged to the inflate budget shared with object streams.
         */
        private void xrefData(byte[] b, int p, int end, Info info) throws Failure {
            if (info.filters == 0) return;
            if (info.filters > 1) throw new Failure();
            if (!info.filter.equals("FlateDecode")) return;
            byte[] data = inflatePrefix(b, p, end, inflateLeft);
            if (data == null) throw new Failure();
            inflateLeft -= data.length;
        }

        /**
         * Go chargeObjStm (corpus v16): one object stream's member lookup work — n decoded length, c compressed length
         * (0 unless FlateDecode), posSum = Σ min(First + offset, n):
         * tokenisation Σ pairs² ≤ {@link #MAX_OBJSTM_PAIR_READS}; one pass Σ pairs × max(n, c) ≤ {@link #MAX_OBJSTM_PASS};
         * decoding Σ posSum + 32 × ⌊posSum / n⌋ × c ≤ {@link #MAX_OBJSTM_WORK}.
         */
        private void chargeObjStm(long pairs, long n, long posSum, long c) throws Failure {
            if (pairs > 0 && pairs > (MAX_OBJSTM_PAIR_READS - objStmPairReads) / pairs) throw new Failure();
            objStmPairReads += pairs * pairs;
            long m = Math.max(n, c);
            if (pairs > 0 && m > 0 && pairs > (MAX_OBJSTM_PASS - objStmPass) / m) throw new Failure();
            objStmPass += pairs * m;
            long w = 0;
            // pairs ≤ 2^13 (above), posSum ≤ pairs × n, c ≤ len(doc): no overflow
            if (n > 0) w = posSum + OBJSTM_COMPRESSED_WEIGHT * (posSum / n) * c;
            if (w > MAX_OBJSTM_WORK - objStmWork) throw new Failure();
            objStmWork += w;
        }

        /** The data after `stream` (FlateDecode ends on its own, whatever /Length says), objects at every header offset. */
        private void objStm(byte[] b, int end, Lex l, Info info) throws Failure {
            if (l.next() != Tok.WORD || !l.v.equals("stream")) return;
            if (info.indirect) throw new Failure(); // /Type /Filter /N /First by reference — never in a legitimate file
            if (!info.typ.equals("ObjStm") && !info.typ.equals("XRef")) return;
            int p = l.pos;
            if (p < end && b[p] == '\r') p++;
            if (p < end && b[p] == '\n') p++;
            p = Math.min(p, end);
            if (info.typ.equals("XRef")) {
                // xref stream: no reference anywhere in /DecodeParms, /Columns ≤ 64 (one xref row)
                if (info.parmsRef || info.columnsMax > MAX_PREDICTOR_COLUMNS) throw new Failure();
                xrefData(b, p, end, info);
                return;
            }
            // An object stream never has an image codec, and the reader resolves the reference before it looks at the
            // codec's name (a cycle) — fail closed.
            if (!info.parmsElemRefs.isEmpty()) throw new Failure();
            if (info.filters == 0) {
                // unfiltered — the data is the rest of the file; the work charge uses a direct /Length when present
                long n = end - p;
                if (info.length >= 0) n = Math.min(n, info.length);
                long[] pr = objStmData(b, p, end, info, n);
                chargeObjStm(pr[0], n, pr[1], 0);
                return;
            }
            if (info.filters > 1) throw new Failure(); // chained filters are not replayed — fail closed
            if (!info.filter.equals("FlateDecode")) return; // the reader does not decode it
            if (info.parms) throw new Failure(); // predictor object streams are not replayed — fail closed
            // c — the compressed length: a direct /Length (the reader decodes only that range), else the rest of the file
            long c = end - p;
            if (info.length >= 0) c = Math.min(c, info.length);
            byte[] data = inflatePrefix(b, p, end, inflateLeft);
            if (data == null) throw new Failure();
            inflateLeft -= data.length;
            budget -= data.length;
            long[] pr = objStmData(data, 0, data.length, info, data.length);
            chargeObjStm(pr[0], data.length, pr[1], c);
        }

        /**
         * Go objStmData (2026-11-04): the offset is computed as the reader does — a non-integer token is 0, a negative
         * offset / /First is kept (int64 wrap); a position before the data → failure; beyond its end → skipped. Returns
         * {pairs read (iterations whose first token is not EOF), posSum = Σ min(First + offset, n) over offsets ≥ 0} for
         * the work charge.
         */
        private long[] objStmData(byte[] b, int base, int end, Info info, long n) throws Failure {
            Lex l = new Lex(b, end, base);
            boolean firstDone = false;
            long len = end - base;
            long pairs = 0;
            long posSum = 0;
            for (long i = 0; i < info.nCount; i++) {
                if (l.next() == Tok.EOF) break;
                pairs++;
                long off = 0;
                if (l.next() == Tok.WORD) {
                    Long v = PdfLexer.toLong(l.v);
                    if (v != null && INT_RE.matcher(l.v).matches()) off = v;
                }
                long at = info.first + off;
                if (at >= 0) posSum += Math.min(at, n); // bytes the reader decodes to find this member
                if (at < 0) throw new Failure();
                if (at >= len || (at == info.first && firstDone)) continue;
                firstDone = firstDone || at == info.first;
                if (budget < 0) throw new Failure();
                obj(b, end, base + (int) at, false);
            }
            if (budget < 0) throw new Failure();
            return new long[] {pairs, posSum};
        }
    }

    /**
     * zlib-inflates the prefix of b[from, to) (stops at the end of the zlib stream or at the first error, keeping what
     * was produced — Go `io.ReadAll(zlib.NewReader)`); null = more than [limit] bytes came out.
     */
    private static byte[] inflatePrefix(byte[] b, int from, int to, int limit) {
        Inflater inf = new Inflater();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            inf.setInput(b, from, to - from);
            byte[] buf = new byte[64 << 10];
            while (!inf.finished()) {
                int n;
                try {
                    n = inf.inflate(buf);
                } catch (DataFormatException e) {
                    break;
                }
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break;
                out.write(buf, 0, n);
                if (out.size() > limit) return null;
            }
        } finally {
            inf.end();
        }
        return out.toByteArray();
    }

    /**
     * Go `checkObjStmGraph`: an object's container stream must not itself be in an object stream; the container's (and
     * its /Extends chain's) header must not reference objects inside object streams; /Extends must not cycle or exceed
     * 64; an xref-referenced /Type /ObjStm container must not carry /Extends at all (corpus v16 — the Go reader re-scans
     * the whole chain on every member lookup). A reader that cannot open or parse the document is not judged here (the
     * caller reports PDF_INVALID).
     */
    private static void checkObjStmGraph(byte[] doc) throws Failure {
        PdfReader r;
        try {
            r = PdfReader.open(doc);
        } catch (PdfReader.WorkLimit e) {
            throw new Failure();
        } catch (Exception e) {
            return;
        }
        Map<Integer, PdfReader.XrefEntry> xr = r.xref;
        TreeSet<Integer> containers = new TreeSet<>();
        for (PdfReader.XrefEntry e : xr.values()) {
            if (!e.compressed) continue;
            if (inStream(xr, new PdfRef(e.stream, 0))) throw new Failure();
            containers.add(e.stream);
        }
        for (int c : containers) {
            Set<PdfRef> seen = new HashSet<>();
            PdfRef p = new PdfRef(c, 0);
            while (registered(xr, p)) {
                if (seen.contains(p) || seen.size() > MAX_OBJSTM_CHAIN) throw new Failure();
                seen.add(p);
                PdfReader.XrefEntry e = xr.get(p.id());
                if (e.compressed) break;
                Object[] h = r.rawHeader(e.off, p.id());
                if (h == null) return;
                if (!(Boolean) h[1]) break;
                PdfDict hdr = (PdfDict) h[0];
                boolean[] bad = {false};
                walkRefs(new PdfObj.Dict(hdr), 0, ref -> {
                    if (inStream(xr, ref)) bad[0] = true;
                });
                if (bad[0]) throw new Failure();
                // Go: `p == c && ext.IsValid() && v.Key("Type").Name() == "ObjStm"` — /Extends present with any value;
                // /Type read (resolved) only after the header references were checked.
                if (p.id() == c && p.gen() == 0 && hdr.has("Extends")) {
                    String typ;
                    try {
                        typ = r.get(hdr, "Type").name();
                    } catch (PdfReader.WorkLimit x) {
                        throw new Failure();
                    } catch (RuntimeException x) {
                        return; // the reader fails on it — not judged here (PDF_INVALID later)
                    }
                    if ("ObjStm".equals(typ)) throw new Failure();
                }
                PdfObj ext = hdr.get("Extends");
                if (!(ext instanceof PdfObj.Ref)) break;
                p = ((PdfObj.Ref) ext).r();
            }
        }
    }

    private static boolean registered(Map<Integer, PdfReader.XrefEntry> xr, PdfRef p) {
        PdfReader.XrefEntry e = xr.get(p.id());
        if (e == null) return false;
        return e.compressed ? p.gen() == 0 : e.gen == p.gen();
    }

    private static boolean inStream(Map<Integer, PdfReader.XrefEntry> xr, PdfRef p) {
        PdfReader.XrefEntry e = xr.get(p.id());
        return e != null && e.compressed && registered(xr, p);
    }

    private static void walkRefs(PdfObj v, int depth, java.util.function.Consumer<PdfRef> fn) {
        if (depth > MAX_NESTING) return;
        if (v instanceof PdfObj.Ref) {
            fn.accept(((PdfObj.Ref) v).r());
        } else if (v instanceof PdfObj.Dict || v instanceof PdfObj.Stream) {
            for (PdfObj x : v.dict().entries.values()) walkRefs(x, depth + 1, fn);
        } else if (v instanceof PdfObj.Arr) {
            for (PdfObj x : ((PdfObj.Arr) v).items()) walkRefs(x, depth + 1, fn);
        }
    }
}
