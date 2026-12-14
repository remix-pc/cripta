package io.github.remixpc.cripta;

/**
 * Tenant or subject keys: how many are wrapped with the current application AEAD key and how many with older ones.
 * When {@code onOlderKeys} is 0, older AEAD keys are no longer needed to open them.
 */
@io.github.remixpc.cripta.Experimental
public record KeyWrapStatus(long keys, long onPrimaryKey, long onOlderKeys) {
}
