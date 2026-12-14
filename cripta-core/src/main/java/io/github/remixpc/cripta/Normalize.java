package io.github.remixpc.cripta;

import java.text.Normalizer;
import java.util.Locale;

/** How a value is normalized before a blind index is computed, so equivalent inputs find the same row. */
public enum Normalize {
    /** Exact match. */
    NONE,
    /** Trims spaces. */
    TRIM,
    /** Trims spaces, lower-cases and applies Unicode NFC. Good for e-mails and names. */
    LOWER_TRIM,
    /** Keeps digits only. Good for CPF, CNPJ and phone numbers typed with or without punctuation. */
    DIGITS_ONLY,
    /** Trims, lower-cases, removes accents and collapses spaces: "  José  DA Silva" becomes "jose da silva". For search. */
    FOLD;

    public String apply(String value) {
        if (value == null) {
            return null;
        }
        return switch (this) {
            case NONE -> value;
            case TRIM -> value.strip();
            case LOWER_TRIM -> Normalizer.normalize(value.strip(), Normalizer.Form.NFC).toLowerCase(Locale.ROOT);
            case DIGITS_ONLY -> value.replaceAll("\\D", "");
            case FOLD -> Normalizer.normalize(value, Normalizer.Form.NFD).replaceAll("\\p{M}+", "")
                    .toLowerCase(Locale.ROOT).strip().replaceAll("\\s+", " ");
        };
    }
}
