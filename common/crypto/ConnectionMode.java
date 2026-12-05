package common.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Program/bağlantı başlangıcında iki istemcinin seçebileceği oturum kipleri:
 * Güvensiz Mod + dört güvenli anahtar değişim algoritması.
 */
public enum ConnectionMode {
    INSECURE("Güvensiz Mod (Şifresiz)", null),
    DH_2048("Güvenli: DH-2048", KeyExchangeMethod.DH_2048),
    RSA_2048("Güvenli: RSA-2048", KeyExchangeMethod.RSA_2048),
    ECDH_P256("Güvenli: ECDH-P256", KeyExchangeMethod.ECDH_P256),
    ML_KEM_768("Güvenli: ML-KEM-768", KeyExchangeMethod.ML_KEM_768);

    private static final Map<String, ConnectionMode> BY_WIRE_NAME = Arrays.stream(values())
            .collect(Collectors.toUnmodifiableMap(Enum::name, Function.identity()));
    private static final Map<KeyExchangeMethod, ConnectionMode> BY_METHOD = Arrays.stream(values())
            .filter(ConnectionMode::isSecure)
            .collect(Collectors.toUnmodifiableMap(ConnectionMode::keyExchangeMethod, Function.identity()));

    private final String label;
    private final KeyExchangeMethod keyExchangeMethod;

    ConnectionMode(String label, KeyExchangeMethod keyExchangeMethod) {
        this.label = label;
        this.keyExchangeMethod = keyExchangeMethod;
    }

    public boolean isSecure() {
        return keyExchangeMethod != null;
    }

    public KeyExchangeMethod keyExchangeMethod() {
        return keyExchangeMethod;
    }

    public byte[] wireBytes() {
        return name().getBytes(StandardCharsets.US_ASCII);
    }

    public String sessionSummary() {
        return isSecure()
                ? keyExchangeMethod + " + AES-128-GCM (Şifreli Oturum)"
                : "Güvensiz Mod (Şifresiz Oturum)";
    }

    public static ConnectionMode fromWireBytes(byte[] wireBytes) {
        if (wireBytes == null || wireBytes.length == 0) {
            throw new IllegalArgumentException("Bağlantı modu bilgisi boş olamaz.");
        }
        String token = new String(wireBytes, StandardCharsets.US_ASCII);
        ConnectionMode mode = BY_WIRE_NAME.get(token);
        if (mode == null) {
            throw new IllegalArgumentException("Desteklenmeyen bağlantı modu: " + token);
        }
        return mode;
    }

    public static ConnectionMode fromKeyExchange(KeyExchangeMethod method) {
        if (method == null) {
            return INSECURE;
        }
        ConnectionMode mode = BY_METHOD.get(method);
        if (mode == null) {
            throw new IllegalArgumentException("Desteklenmeyen anahtar değişim yöntemi: " + method);
        }
        return mode;
    }

    @Override
    public String toString() {
        return label;
    }
}