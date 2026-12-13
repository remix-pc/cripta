package io.github.remixpc.cripta;

/**
 * Masks personal data for logs and screens. Not encryption: masked values cannot be recovered.
 * Null in, null out.
 */
public final class Masker {
    private Masker() {
    }

    /** {@code 123.456.789-09} becomes {@code ***.***.***-09}. */
    public static String cpf(String cpf) {
        if (cpf == null) {
            return null;
        }
        String digits = cpf.replaceAll("\\D", "");
        if (digits.length() != 11) {
            return all(cpf);
        }
        return "***.***.***-" + digits.substring(9);
    }

    /** {@code maria.silva@gmail.com} becomes {@code m***@gmail.com}. */
    public static String email(String email) {
        if (email == null) {
            return null;
        }
        int at = email.indexOf('@');
        if (at <= 0) {
            return all(email);
        }
        return email.charAt(0) + "***" + email.substring(at);
    }

    /** Keeps the last 4 digits of a card number: {@code **** **** **** 1234}. */
    public static String card(String card) {
        if (card == null) {
            return null;
        }
        String digits = card.replaceAll("\\D", "");
        if (digits.length() < 12) {
            return all(card);
        }
        return "**** **** **** " + digits.substring(digits.length() - 4);
    }

    /** Keeps the last 4 digits of a phone: {@code (11) 98765-4321} becomes {@code *******4321}. */
    public static String phone(String phone) {
        if (phone == null) {
            return null;
        }
        return keepLast(phone.replaceAll("\\D", ""), 4);
    }

    /** Replaces every character except the last {@code visible} ones with {@code *}. */
    public static String keepLast(String value, int visible) {
        if (value == null) {
            return null;
        }
        if (visible < 0 || value.length() <= visible) {
            return all(value);
        }
        return "*".repeat(value.length() - visible) + value.substring(value.length() - visible);
    }

    private static String all(String value) {
        return "*".repeat(Math.max(3, Math.min(value.length(), 8)));
    }
}
