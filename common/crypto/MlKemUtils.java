package common.crypto;

import java.nio.charset.StandardCharsets;
import java.security.AsymmetricKey;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** İki istemcinin ortak kullanabileceği ML-KEM-768 bileşeni. */
public final class MlKemUtils {
    public static final String ALGORITHM = "ML-KEM-768";
    public static final String PROVIDER_NAME = "SunJCE";
    public static final int SHARED_SECRET_BYTES = 32;
    public static final int ENCAPSULATION_BYTES = 1088;
    public static final int AES_128_KEY_BYTES = 16;

    private static final byte[] KDF_DOMAIN = "ML-KEM-768-AES-128-SESSION-KEY-V1"
            .getBytes(StandardCharsets.US_ASCII);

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
     * Sunucu tarafında alıcının özel anahtarıyla kapsülden aynı 32 byte sır elde edilir.
     * Doğru boyuttaki değiştirilmiş kapsül hata yerine farklı sır üretebilir
     * (implicit rejection); başarı ayrıca oturum anahtarı doğrulamasıyla kontrol edilir.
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

    /** 32 byte ML-KEM-768 ortak sırrından alan ayrımıyla 16 byte AES-128 oturum anahtarı türetir. */
    public static SecretKey deriveAes128Key(byte[] sharedSecret) throws GeneralSecurityException {
        if (sharedSecret == null || sharedSecret.length != SHARED_SECRET_BYTES) {
            throw new InvalidKeyException("ML-KEM-768 ortak sırrı 32 byte olmalı.");
        }

        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(KDF_DOMAIN);
        digest.update(sharedSecret);
        byte[] hashed = digest.digest();
        try {
            return new SecretKeySpec(hashed, 0, AES_128_KEY_BYTES, "AES");
        } finally {
            Arrays.fill(hashed, (byte) 0);
        }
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