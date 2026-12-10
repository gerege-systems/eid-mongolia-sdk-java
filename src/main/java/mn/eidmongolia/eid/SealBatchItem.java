package mn.eidmongolia.eid;

/**
 * One digest of {@link SealService#sealBatch} (CA dto.SealBatchItem): the same members as a single
 * {@link SealService#seal(String, byte[], HashAlgorithm, String, int)} call. Checked by {@link SealService#sealBatch}
 * before anything is sent.
 *
 * @param digest the prehashed digest; its length must match {@code hash}
 * @param hash SHA-256 | SHA-384 | SHA-512 (null = SHA-256)
 * @param docId a lowercase UUID, or null/"" for none (then {@code revIndex} must be 0)
 * @param revIndex the signature's position in the document (1…16), or 0 for none
 */
public record SealBatchItem(byte[] digest, HashAlgorithm hash, String docId, int revIndex) {

    /** A SHA-256 item without a document reservation. */
    public SealBatchItem(byte[] digest) {
        this(digest, null, null, 0);
    }

    /** An item without a document reservation. */
    public SealBatchItem(byte[] digest, HashAlgorithm hash) {
        this(digest, hash, null, 0);
    }
}
