package mn.eidmongolia.eid.internal;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * CRL scope (RFC 5280 §5.2, §6.3.3) — Go reference {@code validate.CRLScopeOf}, {@code CRLRevokedIn}, {@code parseIDP},
 * {@code certDPs} (eid-mongolia-sdk-go v0.33.0, corpus v16). Shared by the PDF validator and the PAdES LTV collector,
 * each of which parses the CRL itself and checks the issuer name, AKI, the issuer's cRLSign key usage and the signature;
 * this class decides the extension part. Certificates are read only through {@link Cert}.
 */
public final class CrlScope {
    /** Not evidence for this certificate at all (neither good nor revoked). */
    public static final int OUT_OF_SCOPE = 0;
    /** The issuer's complete CRL covering the certificate: listed → revoked, else (fresh) good. */
    public static final int COMPLETE = 1;
    /** Covers the certificate but not every reason (delta CRL, onlySomeReasons): revocation evidence only, never good. */
    public static final int PARTIAL = 2;

    /** CRLReason values (RFC 5280 §5.3.1) the TSA rule treats as benign, and removeFromCRL (delta CRLs only). */
    public static final int REASON_AFFILIATION_CHANGED = 3;
    public static final int REASON_SUPERSEDED = 4;
    public static final int REASON_CESSATION_OF_OPERATION = 5;
    public static final int REASON_REMOVE_FROM_CRL = 8;

    private static final String OID_AKI = "2.5.29.35";
    private static final String OID_CRL_NUMBER = "2.5.29.20";
    private static final String OID_DELTA_CRL_INDICATOR = "2.5.29.27";
    private static final String OID_ISSUING_DIST_POINT = "2.5.29.28";
    private static final String OID_FRESHEST_CRL = "2.5.29.46";
    private static final String OID_AIA = "1.3.6.1.5.5.7.1.1";
    private static final String OID_ENTRY_REASON_CODE = "2.5.29.21";
    private static final String OID_ENTRY_INVALIDITY_DATE = "2.5.29.24";
    private static final String OID_ENTRY_CERT_ISSUER = "2.5.29.29";

    private CrlScope() {
    }

    /** One CRL or CRL-entry extension (Go x509 {@code parseExtension}). */
    public static final class Ext {
        public final String oid;
        public final boolean critical;
        public final byte[] value;

        Ext(String oid, boolean critical, byte[] value) {
            this.oid = oid;
            this.critical = critical;
            this.value = value;
        }
    }

    /**
     * Extensions ::= SEQUENCE OF Extension, each read like Go x509 {@code parseExtension}: OID, an optional DER BOOLEAN
     * (one byte, 0x00 or 0xff) and the OCTET STRING value, with cryptobyte's DER length rule (a non-minimal length fails).
     * Throws {@link IllegalArgumentException} when malformed (Go: the CRL does not parse).
     */
    public static List<Ext> parseExtensions(Der.Tlv seq) {
        if (seq.tag != Der.SEQUENCE) throw new IllegalArgumentException("CRL extensions");
        strict(seq.buf, seq.start, seq.end);
        List<Ext> out = new ArrayList<>();
        for (Der.Tlv e : strictChildren(seq)) {
            if (e.tag != Der.SEQUENCE) throw new IllegalArgumentException("CRL extension");
            List<Der.Tlv> p = strictChildren(e);
            if (p.isEmpty() || p.get(0).tag != Der.OID) throw new IllegalArgumentException("CRL extension id");
            int i = 1;
            boolean critical = false;
            if (i < p.size() && p.get(i).tag == Der.BOOLEAN) {
                Der.Tlv b = p.get(i++);
                if (b.length() != 1 || (b.buf[b.valueStart] != 0 && b.buf[b.valueStart] != (byte) 0xff)) {
                    throw new IllegalArgumentException("CRL extension critical field");
                }
                critical = b.buf[b.valueStart] != 0;
            }
            if (i >= p.size() || p.get(i).tag != Der.OCTET_STRING) throw new IllegalArgumentException("CRL extension value");
            out.add(new Ext(p.get(0).oid(), critical, p.get(i).value()));
        }
        return out;
    }

    /**
     * The entry's reasonCode (Go x509 {@code RevocationListEntry.ReasonCode}; absent → 0 = unspecified). A reasonCode that
     * is not a minimally encoded ENUMERATED throws (Go: the CRL does not parse).
     */
    public static int reasonCode(List<Ext> entryExts) {
        int reason = 0;
        for (Ext e : entryExts) {
            if (!e.oid.equals(OID_ENTRY_REASON_CODE)) continue;
            Der.Tlv t = strict(e.value, 0, e.value.length);
            // cryptobyte ReadASN1Enum: a minimal ENUMERATED that fits an int64 (Go int)
            if (t.tag != Der.ENUMERATED || t.length() == 0 || t.length() > 8 || !minimalInt(t)) {
                throw new IllegalArgumentException("malformed reasonCode extension");
            }
            long r = t.bigInt().longValue();
            reason = (int) Math.max(Integer.MIN_VALUE, Math.min(Integer.MAX_VALUE, r)); // only 3, 4, 5 and 8 are compared
        }
        return reason;
    }

    /** cryptobyte asn1Signed: no redundant leading 0x00 / 0xff byte. */
    private static boolean minimalInt(Der.Tlv t) {
        if (t.length() < 2) return true;
        int b0 = t.buf[t.valueStart] & 0xff;
        int b1 = t.buf[t.valueStart + 1] & 0xff;
        return !(b0 == 0 && (b1 & 0x80) == 0 || b0 == 0xff && (b1 & 0x80) == 0x80);
    }

    /**
     * The extension part of Go {@code CRLScopeOf} for a CRL whose issuer, AKI, issuer key usage and signature the caller
     * has accepted: CRL extensions AKI, CRL Number, Freshest CRL, AIA known; Delta CRL Indicator → {@link #PARTIAL};
     * Issuing Distribution Point → {@link #idpCovers}; any other critical one → {@link #OUT_OF_SCOPE}. Entry extensions
     * reasonCode, invalidityDate known; certificateIssuer (indirect CRL) or any other critical one → out of scope. No IDP
     * while every cRLIssuer-less distribution point of [cert] carries reasons → partial (§6.3.3 d).
     */
    public static int extensionScope(List<Ext> crlExts, List<List<Ext>> entryExts, Cert cert) {
        int scope = COMPLETE;
        boolean hasIdp = false;
        for (Ext e : crlExts) {
            switch (e.oid) {
                case OID_AKI:
                case OID_CRL_NUMBER:
                case OID_FRESHEST_CRL:
                case OID_AIA:
                    break;
                case OID_DELTA_CRL_INDICATOR:
                    scope = PARTIAL;
                    break;
                case OID_ISSUING_DIST_POINT: {
                    hasIdp = true;
                    Idp idp = parseIdp(e.value);
                    if (idp == null) return OUT_OF_SCOPE;
                    int c = idp.covers(cert);
                    if (c == OUT_OF_SCOPE) return OUT_OF_SCOPE;
                    if (c == PARTIAL) scope = PARTIAL;
                    break;
                }
                default:
                    if (e.critical) return OUT_OF_SCOPE;
            }
        }
        for (List<Ext> entry : entryExts) {
            for (Ext e : entry) {
                switch (e.oid) {
                    case OID_ENTRY_REASON_CODE:
                    case OID_ENTRY_INVALIDITY_DATE:
                        break;
                    case OID_ENTRY_CERT_ISSUER:
                        return OUT_OF_SCOPE;
                    default:
                        if (e.critical) return OUT_OF_SCOPE;
                }
            }
        }
        if (!hasIdp && allDpsReasonLimited(cert)) scope = PARTIAL;
        return scope;
    }

    /**
     * Go {@code CRLRevokedIn}: the index of [cert]'s entry in a CRL of [scope] — complete: the first entry with its serial;
     * partial: the first such entry whose reason is not removeFromCRL; out of scope: never. -1 = not revoked.
     */
    public static int revokedIndex(List<java.math.BigInteger> serials, List<Integer> reasons, java.math.BigInteger serial, int scope) {
        if (scope == OUT_OF_SCOPE) return -1;
        for (int i = 0; i < serials.size(); i++) {
            if (!serials.get(i).equals(serial)) continue;
            if (scope == PARTIAL && reasons.get(i) == REASON_REMOVE_FROM_CRL) continue;
            return i;
        }
        return -1;
    }

    /** Go {@code benignReason}: affiliationChanged, superseded or cessationOfOperation (no key compromise implied). */
    public static boolean benignReason(int r) {
        return r == REASON_AFFILIATION_CHANGED || r == REASON_SUPERSEDED || r == REASON_CESSATION_OF_OPERATION;
    }

    // ── Issuing Distribution Point (RFC 5280 §5.2.5) ──

    /** Go issuingDistPoint: dpName = the whole DistributionPointName element (fullName [0] / nameRelativeToCRLIssuer [1]). */
    static final class Idp {
        byte[] dpName = new byte[0];
        boolean userOnly;
        boolean caOnly;
        boolean attrOnly;
        boolean someReasons;
        boolean indirect;

        /** Go {@code covers} (§6.3.3 b.2, d). */
        int covers(Cert cert) {
            boolean isCa = cert.basicConstraintsValid() && cert.isCa();
            if (indirect || attrOnly || userOnly && isCa || caOnly && !isCa) return OUT_OF_SCOPE;
            int partial = someReasons ? PARTIAL : COMPLETE;
            if (dpName.length == 0) return allDpsReasonLimited(cert) ? PARTIAL : partial;
            List<CertDp> dps = certDps(cert);
            if (dps == null) return OUT_OF_SCOPE;
            List<byte[]> want = generalNames(dpName);
            int best = OUT_OF_SCOPE;
            for (CertDp dp : dps) {
                boolean match = Arrays.equals(dp.name, dpName);
                for (byte[] g : generalNames(dp.name)) {
                    for (byte[] w : want) match |= Arrays.equals(w, g);
                }
                if (!match) continue;
                if (dp.reasons) {
                    if (best != COMPLETE) best = PARTIAL;
                } else {
                    best = COMPLETE;
                }
            }
            return best == COMPLETE ? partial : best;
        }
    }

    /** Go {@code parseIDP}; null when it does not parse (→ out of scope). */
    static Idp parseIdp(byte[] der) {
        try {
            Der.Tlv top = strict(der, 0, der.length);
            if (top.tag != Der.SEQUENCE || top.end != der.length) return null;
            // Each optional field is read only when its tag is next (cryptobyte ReadOptionalASN1); anything left over —
            // including an element that does not parse — fails (!seq.Empty()).
            List<Der.Tlv> f = strictChildren(top);
            Idp idp = new Idp();
            int i = 0;
            if (i < f.size() && f.get(i).tag == Der.ctx(0)) {
                Der.Tlv dp = f.get(i++);
                List<Der.Tlv> inner = strictChildren(dp);
                if (inner.size() != 1 || inner.get(0).tag != Der.ctx(0) && inner.get(0).tag != Der.ctx(1)) return null;
                idp.dpName = inner.get(0).encoded();
            }
            Boolean b;
            if ((b = optBool(f, i, 1)) == null) return null;
            if (i < f.size() && f.get(i).tag == Der.ctx(1, false)) i++;
            idp.userOnly = b;
            if ((b = optBool(f, i, 2)) == null) return null;
            if (i < f.size() && f.get(i).tag == Der.ctx(2, false)) i++;
            idp.caOnly = b;
            if (i < f.size() && f.get(i).tag == Der.ctx(3, false)) {
                idp.someReasons = true;
                i++;
            }
            if ((b = optBool(f, i, 4)) == null) return null;
            if (i < f.size() && f.get(i).tag == Der.ctx(4, false)) i++;
            idp.indirect = b;
            if ((b = optBool(f, i, 5)) == null) return null;
            if (i < f.size() && f.get(i).tag == Der.ctx(5, false)) i++;
            idp.attrOnly = b;
            if (i != f.size()) return null;
            if (idp.userOnly && idp.caOnly) return null;
            return idp;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** An optional implicit [n] BOOLEAN at f[i]: absent → false; one byte 0x00 / 0xff → its value; else null (malformed). */
    private static Boolean optBool(List<Der.Tlv> f, int i, int n) {
        if (i >= f.size() || f.get(i).tag != Der.ctx(n, false)) return Boolean.FALSE;
        Der.Tlv v = f.get(i);
        if (v.length() != 1) return null;
        int c = v.buf[v.valueStart] & 0xff;
        if (c != 0x00 && c != 0xff) return null;
        return c == 0xff;
    }

    /** A cRLIssuer-less distribution point of a certificate's CDP: name = the DistributionPointName element (DER). */
    private static final class CertDp {
        final byte[] name;
        final boolean reasons;

        CertDp(byte[] name, boolean reasons) {
            this.name = name;
            this.reasons = reasons;
        }
    }

    /** Go {@code certDPs}: the named, cRLIssuer-less DPs of [cert]'s CRL Distribution Points; null when absent or malformed. */
    private static List<CertDp> certDps(Cert cert) {
        byte[] v = cert.extensionValue(Cert.OID_CRL_DP);
        if (v == null) return null;
        try {
            Der.Tlv seq = strict(v, 0, v.length);
            if (seq.tag != Der.SEQUENCE) return null;
            List<CertDp> out = new ArrayList<>();
            int p = seq.valueStart;
            while (p < seq.end) {
                Der.Tlv dp = strict(v, p, seq.end);
                p = dp.end;
                if (dp.tag != Der.SEQUENCE) return null;
                // cryptobyte order: ReadOptionalASN1 [0], PeekASN1Tag / SkipOptionalASN1 [1], PeekASN1Tag [2] — later
                // elements are not parsed.
                int q = dp.valueStart;
                Der.Tlv dpName = null;
                if (q < dp.end && (v[q] & 0xff) == Der.ctx(0)) {
                    dpName = strict(v, q, dp.end);
                    q = dpName.end;
                }
                boolean reasons = q < dp.end && (v[q] & 0xff) == Der.ctx(1, false);
                if (reasons) q = strict(v, q, dp.end).end;
                // cRLIssuer [2] — another CRL issuer (indirect): this DP is not matched.
                if (dpName == null || q < dp.end && (v[q] & 0xff) == Der.ctx(2)) continue;
                if (dpName.length() == 0) return null; // ReadAnyASN1Element of an empty [0]
                out.add(new CertDp(strict(dpName.buf, dpName.valueStart, dpName.end).encoded(), reasons));
            }
            return out;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Go {@code allDPsReasonLimited}: [cert] has named cRLIssuer-less DPs and every one carries reasons. */
    static boolean allDpsReasonLimited(Cert cert) {
        List<CertDp> dps = certDps(cert);
        if (dps == null || dps.isEmpty()) return false;
        for (CertDp d : dps) if (!d.reasons) return false;
        return true;
    }

    /** Go {@code generalNames}: each GeneralName element of a fullName [0] DistributionPointName; else empty. */
    private static List<byte[]> generalNames(byte[] dpName) {
        List<byte[]> out = new ArrayList<>();
        try {
            Der.Tlv names = strict(dpName, 0, dpName.length);
            if (names.tag != Der.ctx(0)) return out;
            int p = names.valueStart;
            while (p < names.end) {
                Der.Tlv g = strict(dpName, p, names.end);
                out.add(g.encoded());
                p = g.end;
            }
            return out;
        } catch (RuntimeException e) {
            return new ArrayList<>();
        }
    }

    /** {@link Der#parse} with cryptobyte's DER length rule (minimal length encoding). */
    private static Der.Tlv strict(byte[] b, int off, int limit) {
        Der.Tlv t = Der.parse(b, off, limit);
        int hdr = t.valueStart - t.start;
        int len = t.length();
        if (hdr > 2) {
            // long form: no leading zero length byte, and needed (len ≥ 128), in as few bytes as possible
            int n = hdr - 2;
            if ((b[off + 2] & 0xff) == 0 || len < 128 || n > 1 && len < (1 << (8 * (n - 1)))) throw new IllegalArgumentException("DER length");
        } else if ((b[off + 1] & 0xff) >= 0x80) {
            throw new IllegalArgumentException("DER length"); // 0x80 (indefinite) with no length bytes
        }
        return t;
    }

    private static List<Der.Tlv> strictChildren(Der.Tlv t) {
        List<Der.Tlv> out = new ArrayList<>();
        int p = t.valueStart;
        while (p < t.end) {
            Der.Tlv c = strict(t.buf, p, t.end);
            out.add(c);
            p = c.end;
        }
        return out;
    }
}
