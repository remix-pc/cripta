package io.github.remixpc.cripta;

import java.util.Optional;

/** Persists one encrypted keyset per data subject (person). See {@link SubjectCipher}. */
public interface SubjectKeyStore {
    Optional<String> load(String subjectId);

    /** Stores the keyset unless the subject already has one. Returns false if it already existed. */
    boolean saveIfAbsent(String subjectId, String encryptedKeyset);

    /** Deletes the subject's key. Returns false if there was none. */
    boolean delete(String subjectId);

    /** Replaces the keyset only if it still is {@code expected} (compare-and-set). Needed for key rotation. */
    default boolean replace(String subjectId, String expected, String replacement) {
        throw new UnsupportedOperationException(getClass().getSimpleName() + " does not support key rotation");
    }

    /** Up to {@code limit} ids after {@code after} (null: from the start), in order. Needed to re-wrap all keys. */
    default java.util.List<String> ids(String after, int limit) {
        throw new UnsupportedOperationException(getClass().getSimpleName() + " cannot list its keys");
    }
}
