package common.crypto;

/** İki istemcinin de bağlantı başında seçebileceği anahtar kurma yöntemleri. */
public enum KeyExchangeMethod {
    DH_2048("DH-2048"),
    RSA_2048("RSA-2048"),
    ECDH_P256("ECDH-P256"),
    ML_KEM_768("ML-KEM-768");

    private final String label;

    KeyExchangeMethod(String label) {
        this.label = label;
    }

    @Override
    public String toString() {
        return label;
    }
}
