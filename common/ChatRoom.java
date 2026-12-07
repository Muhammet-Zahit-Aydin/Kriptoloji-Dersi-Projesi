package common;

/** İki istemci ve sunucu için ortak oda adı kuralları. */
public final class ChatRoom {
    public static final String DEFAULT_NAME = "Genel";
    public static final int MAX_NAME_LENGTH = 40;

    private ChatRoom() { }

    /** Kenar boşlukları kaldırılır; oda adlarında büyük/küçük harf ayrımı vardır. */
    public static String normalizeName(String name) {
        if (name == null) {
            throw new IllegalArgumentException("Oda adı gerekli.");
        }
        // Satır sonu gibi karakterler hem oda eşleşmesini hem sunucu kaydını bozabilir.
        if (name.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Oda adı kontrol karakteri içeremez.");
        }
        String normalized = name.strip();
        if (normalized.isEmpty() || normalized.length() > MAX_NAME_LENGTH) {
            throw new IllegalArgumentException("Oda adı 1-40 karakter arasında olmalı.");
        }
        return normalized;
    }
}
