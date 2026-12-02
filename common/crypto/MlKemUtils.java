package common.crypto;

import java.security.AsymmetricKey;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

/** İki istemcinin ortak kullanabileceği ML-KEM-768 hazırlık bileşeni. */
public final class MlKemUtils {
    public static final String ALGORITHM = "ML-KEM-768";
    public static final String PROVIDER_NAME = "SunJCE";
    public static final int SHARED_SECRET_BYTES = 32;
    public static final int ENCAPSULATION_BYTES = 1088;

    private MlKemUtils() { }

    /** Açık anahtar kapsülleme, özel anahtar kapsül açma tarafında kullanılır. */
    public static KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM, PROVIDER_NAME);
        generator.initialize(NamedParameterSpec.ML_KEM_768);
        return generator.generateKeyPair();
    }

    /** Alıcının X.509 SubjectPublicKeyInfo DER açık anahtarını çözer. */
    public static PublicKey getPublicKeyFromBytes(byte[] encoded) throws GeneralSecurityException {
        if (encoded == null || encoded.length == 0) {
            throw new InvalidKeyException("ML-KEM-768 açık anahtarı boş olamaz.");
        }

        KeyFactory factory = KeyFactory.getInstance(ALGORITHM, PROVIDER_NAME);
        PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(encoded));
        validateKey(publicKey);
        return publicKey;
    }

    /**
     * İstemci, alıcının açık anahtarıyla yeni ortak sır ve kapsül üretir.
     * Sonucun key() alanı yerelde kalır; karşı tarafa yalnızca encapsulation() verilir.
     */
    public static KEM.Encapsulated encapsulate(PublicKey receiverPublicKey)
            throws GeneralSecurityException {
        validateKey(receiverPublicKey);
        KEM kem = KEM.getInstance(ALGORITHM, PROVIDER_NAME);
        return kem.newEncapsulator(receiverPublicKey).encapsulate();
    }

    /**
     * Yerel doğrulamada, alıcının özel anahtarıyla kapsülden aynı sır elde edilir.
     * Doğru boyuttaki değiştirilmiş kapsül hata yerine farklı sır üretebilir
     * (implicit rejection); başarı ayrıca oturum katmanında doğrulanmalıdır.
     */
    public static SecretKey decapsulate(PrivateKey receiverPrivateKey, byte[] encapsulation)
            throws GeneralSecurityException {
        validateKey(receiverPrivateKey);
        if (encapsulation == null || encapsulation.length != ENCAPSULATION_BYTES) {
            throw new DecapsulateException("ML-KEM-768 kapsülü 1088 byte olmalı.");
        }

        KEM kem = KEM.getInstance(ALGORITHM, PROVIDER_NAME);
        return kem.newDecapsulator(receiverPrivateKey).decapsulate(encapsulation);
    }

    private static void validateKey(AsymmetricKey key) throws InvalidKeyException {
        // getAlgorithm() aile adını döndürür; 512/768/1024 ayrımı parametreden yapılır.
        if (key == null
                || !"ML-KEM".equalsIgnoreCase(key.getAlgorithm())
                || !(key.getParams() instanceof NamedParameterSpec parameters)
                || !ALGORITHM.equalsIgnoreCase(parameters.getName())) {
            throw new InvalidKeyException("ML-KEM-768 parametreli anahtar gerekli.");
        }
    }
}
