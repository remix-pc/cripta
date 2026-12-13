package io.github.remixpc.cripta;

import java.util.Optional;

/** Persists one encrypted keyset per data subject (person). See {@link SubjectCipher}. */
public interface SubjectKeyStore {
    Optional<String> load(String subjectId);

    /** Stores the keyset unless the subject already has one. Returns false if it already existed. */
    boolean saveIfAbsent(String subjectId, String encryptedKeyset);

    /** Deletes the subject's key. Returns false if there was none. */
    boolean delete(String subjectId);
}
