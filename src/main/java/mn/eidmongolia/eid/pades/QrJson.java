package mn.eidmongolia.eid.pades;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import mn.eidmongolia.eid.internal.Text;

/**
 * The strict «My QR» JSON reader — the same rules as the Go reference ({@code verifyQR}: {@code jsonObject} /
 * {@code jsonString} / {@code jsonInt}, {@code jsonStrict}) and the Swift / Kotlin strict parsers, so that every SDK takes
 * the same accept / reject decision on the same bytes:
 * <ul>
 *   <li>the text is strict UTF-8; JSON white space is space, tab, CR, LF only (a BOM is an error);</li>
 *   <li>{@link #object}: exactly one object, members in order, no duplicate member name (after unescaping) at that level,
 *       nothing but white space after it; member values are kept as raw text and validated (RFC 8259 grammar) but not
 *       interpreted — duplicate names inside a nested value are not an error;</li>
 *   <li>at most {@value #MAX_DEPTH} nested arrays / objects, the outer object included; the validator is iterative, so
 *       no input can exhaust the stack;</li>
 *   <li>an unpaired UTF-16 surrogate escape ({@code \\ud800}) is never a valid string: {@link #string} returns null for
 *       it, {@link #loneSurrogate} finds it anywhere in a text (member names decode it to U+FFFD, which every name rule
 *       then rejects);</li>
 *   <li>{@link #integer}: Go {@code strconv.ParseInt(raw, 10, 64)} — an integer literal that fits an int64
 *       ({@code 1.0}, {@code 1e3} and out-of-range values are not integers).</li>
 * </ul>
 * Not for other JSON in the SDK ({@link Json} is the general reader).
 */
final class QrJson {
    private QrJson() {
    }

    /** U+FFFD: an unpaired surrogate escape in a member name (never accepted — see the class comment). */
    private static final char REPLACEMENT = (char) 0xFFFD;

    /** Nested arrays / objects in one document, the outer object included (System.Text.Json default, Swift / Kotlin). */
    static final int MAX_DEPTH = 64;

    /** One object member: the unescaped name and the value's raw JSON text (no surrounding white space). */
    record Member(String key, String raw) {
    }

    /** Strict UTF-8 (Go {@code utf8.Valid}: no overlong forms, no surrogates, ≤ U+10FFFF) → text; otherwise null. */
    static String utf8(byte[] b) {
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /** Go {@code jsonObject}: the members of one JSON object in order, or null (not an object, duplicate name, trailing data). */
    static List<Member> object(String s) {
        if (s == null || s.isEmpty()) return null;
        int n = s.length();
        int p = ws(s, 0);
        if (p >= n || s.charAt(p) != '{') return null;
        p = ws(s, p + 1);
        List<Member> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        if (p < n && s.charAt(p) == '}') {
            p++;
        } else {
            while (true) {
                if (p >= n || s.charAt(p) != '"') return null;
                int e = skipString(s, p);
                if (e < 0) return null;
                String k = unquote(s, p, e, false);
                if (!seen.add(k)) return null;
                p = ws(s, e);
                if (p >= n || s.charAt(p) != ':') return null;
                p = ws(s, p + 1);
                int ve = skipValue(s, p);
                if (ve < 0) return null;
                out.add(new Member(k, s.substring(p, ve)));
                p = ws(s, ve);
                if (p >= n) return null;
                char c = s.charAt(p++);
                if (c == '}') break;
                if (c != ',') return null;
                p = ws(s, p);
            }
        }
        return ws(s, p) == n ? out : null;
    }

    /** Members by name (names are unique — {@link #object} rejects duplicates). */
    static Map<String, String> map(List<Member> members) {
        Map<String, String> m = new HashMap<>();
        for (Member x : members) m.put(x.key(), x.raw());
        return m;
    }

    /**
     * Go {@code jsonString}: the unescaped value when [raw] is a JSON string, else null (absent, null, number …, or a
     * string with an unpaired surrogate escape).
     */
    static String string(String raw) {
        if (raw == null || raw.isEmpty() || raw.charAt(0) != '"') return null;
        return unquote(raw, 0, raw.length(), true);
    }

    /** [s] (validated JSON text) contains an unpaired UTF-16 surrogate escape in any string (Go {@code jsonLoneSurrogate}). */
    static boolean loneSurrogate(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) != '\\') continue;
            if (s.charAt(i + 1) != 'u') {
                i++;
                continue;
            }
            int r = hex4(s, i + 2);
            i += 5;
            if (!Character.isSurrogate((char) r)) continue;
            int r2 = i + 6 < s.length() && s.charAt(i + 1) == '\\' && s.charAt(i + 2) == 'u' ? hex4(s, i + 3) : -1;
            if (!Character.isHighSurrogate((char) r) || r2 < 0 || !Character.isLowSurrogate((char) r2)) return true;
            i += 6;
        }
        return false;
    }

    /** Go {@code jsonInt}: the value when [raw] is an integer literal within int64, else null. */
    static Long integer(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (!(c >= '0' && c <= '9') && !(i == 0 && c == '-')) return null;
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** The raw elements of a JSON array ([raw] is a value already validated by {@link #object}), or null when not an array. */
    static List<String> array(String raw) {
        if (raw == null || raw.isEmpty() || raw.charAt(0) != '[') return null;
        List<String> out = new ArrayList<>();
        int p = ws(raw, 1);
        if (p < raw.length() && raw.charAt(p) == ']') return out;
        while (true) {
            int e = skipValue(raw, p);
            if (e < 0) return null;
            out.add(raw.substring(p, e));
            p = ws(raw, e);
            if (p >= raw.length()) return null;
            char c = raw.charAt(p++);
            if (c == ']') return out;
            if (c != ',') return null;
            p = ws(raw, p);
        }
    }

    private static int ws(String s, int p) {
        while (p < s.length()) {
            char c = s.charAt(p);
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
            p++;
        }
        return p;
    }

    /** One member value starting at [p] (iterative; ≤ {@link #MAX_DEPTH} − 1 levels below the outer object) → the index after it, or -1. */
    static int skipValue(String s, int p) {
        int n = s.length();
        boolean[] objects = new boolean[16]; // open containers: true = object, false = array
        int depth = 0;
        while (true) {
            // A value starts at p.
            if (p >= n) return -1;
            char c = s.charAt(p);
            if (c == '{' || c == '[') {
                if (depth == MAX_DEPTH - 1) return -1;
                if (depth == objects.length) objects = Arrays.copyOf(objects, depth * 2);
                objects[depth++] = c == '{';
                p = ws(s, p + 1);
                if (p < n && s.charAt(p) == (c == '{' ? '}' : ']')) {
                    depth--;
                    p++;
                } else {
                    if (c == '{' && (p = memberName(s, p)) < 0) return -1;
                    continue;
                }
            } else if (c == '"') {
                if ((p = skipString(s, p)) < 0) return -1;
            } else if (c == 't' || c == 'f' || c == 'n') {
                String w = c == 't' ? "true" : c == 'f' ? "false" : "null";
                if (!s.startsWith(w, p)) return -1;
                p += w.length();
            } else if (c == '-' || (c >= '0' && c <= '9')) {
                if ((p = skipNumber(s, p)) < 0) return -1;
            } else {
                return -1;
            }
            // A value ended at p: close containers until the next value or the end.
            while (true) {
                if (depth == 0) return p;
                p = ws(s, p);
                if (p >= n) return -1;
                char d = s.charAt(p);
                boolean obj = objects[depth - 1];
                if (d == ',') {
                    p = ws(s, p + 1);
                    if (obj && (p = memberName(s, p)) < 0) return -1;
                    break;
                }
                if (d != (obj ? '}' : ']')) return -1;
                depth--;
                p++;
            }
        }
    }

    /** {@code "name" :} at [p] → the index of the value (after white space), or -1. */
    private static int memberName(String s, int p) {
        if (p >= s.length() || s.charAt(p) != '"') return -1;
        if ((p = skipString(s, p)) < 0) return -1;
        p = ws(s, p);
        if (p >= s.length() || s.charAt(p) != ':') return -1;
        return ws(s, p + 1);
    }

    /** A JSON string literal at [p] (s[p] == '"') → the index after the closing quote, or -1. */
    private static int skipString(String s, int p) {
        int n = s.length();
        for (int i = p + 1; i < n; ) {
            char c = s.charAt(i);
            if (c == '"') return i + 1;
            if (c < 0x20) return -1;
            if (c != '\\') {
                i++;
                continue;
            }
            if (i + 1 >= n) return -1;
            char e = s.charAt(i + 1);
            if (e == 'u') {
                if (i + 6 > n) return -1;
                for (int k = 2; k < 6; k++) if (Text.hexVal(s.charAt(i + k)) < 0) return -1;
                i += 6;
            } else if ("\"\\/bfnrt".indexOf(e) >= 0) {
                i += 2;
            } else {
                return -1;
            }
        }
        return -1;
    }

    /** RFC 8259 number at [p] → the index after it, or -1. */
    private static int skipNumber(String s, int p) {
        int n = s.length();
        if (s.charAt(p) == '-') p++;
        if (p >= n) return -1;
        char c = s.charAt(p);
        if (c == '0') {
            p++;
        } else if (c >= '1' && c <= '9') {
            while (p < n && s.charAt(p) >= '0' && s.charAt(p) <= '9') p++;
        } else {
            return -1;
        }
        if (p < n && s.charAt(p) == '.') {
            int d = ++p;
            while (p < n && s.charAt(p) >= '0' && s.charAt(p) <= '9') p++;
            if (p == d) return -1;
        }
        if (p < n && (s.charAt(p) == 'e' || s.charAt(p) == 'E')) {
            p++;
            if (p < n && (s.charAt(p) == '+' || s.charAt(p) == '-')) p++;
            int d = p;
            while (p < n && s.charAt(p) >= '0' && s.charAt(p) <= '9') p++;
            if (p == d) return -1;
        }
        return p;
    }

    /**
     * The validated string literal s[a, b) unescaped; an unpaired surrogate escape → null when [strict], else U+FFFD.
     */
    private static String unquote(String s, int a, int b, boolean strict) {
        int end = b - 1; // closing quote
        StringBuilder sb = new StringBuilder(end - a);
        for (int i = a + 1; i < end; ) {
            char c = s.charAt(i);
            if (c != '\\') {
                sb.append(c);
                i++;
                continue;
            }
            char e = s.charAt(i + 1);
            i += 2;
            switch (e) {
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'n': sb.append('\n'); break;
                case 'r': sb.append('\r'); break;
                case 't': sb.append('\t'); break;
                case 'u': {
                    char r = (char) hex4(s, i);
                    i += 4;
                    if (!Character.isSurrogate(r)) {
                        sb.append(r);
                        break;
                    }
                    int r2 = i + 6 <= end && s.charAt(i) == '\\' && s.charAt(i + 1) == 'u' ? hex4(s, i + 2) : -1;
                    if (Character.isHighSurrogate(r) && r2 >= 0 && Character.isLowSurrogate((char) r2)) {
                        sb.append(r).append((char) r2);
                        i += 6;
                    } else {
                        if (strict) return null;
                        sb.append(REPLACEMENT);
                    }
                    break;
                }
                default: sb.append(e); // " \ /
            }
        }
        return sb.toString();
    }

    private static int hex4(String s, int i) {
        int v = 0;
        for (int k = 0; k < 4; k++) {
            int h = Text.hexVal(s.charAt(i + k));
            if (h < 0) return -1;
            v = (v << 4) | h;
        }
        return v;
    }
}
