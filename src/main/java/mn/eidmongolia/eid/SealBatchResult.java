package mn.eidmongolia.eid;

import java.time.Instant;
import java.util.List;

/**
 * POST /seal/{orgEtsi}/batch (CA dto.SealBatchResponse) — already checked by {@link SealService#sealBatch}: every
 * signature verifies over its item's digest with the one e-Seal certificate.
 *
 * @param signatures {@code signatures.get(i)} is the signature of {@code items.get(i)} (same order)
 * @param certificate the sealing certificate (DER), returned once for the whole batch
 * @param certificateLevel that certificate's own level
 * @param rawJson the server's raw JSON
 */
public record SealBatchResult(String orgEtsi, List<Signature> signatures, byte[] certificate, String certificateLevel,
    Instant sealedAt, String rawJson) {

    /**
     * @param signature ECDSA signature over the item's digest (ASN.1 DER)
     * @param signatureAlgorithm e.g. ecdsa-with-SHA256 (from the item's hash)
     */
    public record Signature(byte[] signature, String signatureAlgorithm) {
        public Signature {
            signature = signature.clone();
        }

        @Override
        public byte[] signature() {
            return signature.clone();
        }
    }

    public SealBatchResult {
        signatures = List.copyOf(signatures);
        certificate = certificate.clone();
    }

    @Override
    public byte[] certificate() {
        return certificate.clone();
    }
}
