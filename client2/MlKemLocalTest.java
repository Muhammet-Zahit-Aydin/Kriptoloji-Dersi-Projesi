package client2;

import common.crypto.MlKemUtils;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.util.Arrays;
import javax.crypto.KEM;

/** Sunucu gerektirmeden Client-2 kapsüllemesini ve yerel alıcı rolünü doğrular. */
public final class MlKemLocalTest {
    private MlKemLocalTest() { }

    public static void main(String[] args) throws Exception {
        // Alıcı rolü anahtar çiftini üretir; özel anahtar bu rolde kalır.
        KeyPair receiverKeys = MlKemUtils.generateKeyPair();
        byte[] encodedPublicKey = receiverKeys.getPublic().getEncoded();

        // Client-2 yalnızca alıcının kodlanmış açık anahtarını kullanır.
        PublicKey receiverAtClient = MlKemUtils.getPublicKeyFromBytes(encodedPublicKey);
        KEM.Encapsulated clientResult = MlKemUtils.encapsulate(receiverAtClient);
        byte[] encapsulation = clientResult.encapsulation();

        // Alıcıya ortak sır verilmez; aynı sır özel anahtar ve kapsülden bulunur.
        byte[] receiverSecret = MlKemUtils.decapsulate(receiverKeys.getPrivate(), encapsulation).getEncoded();
        byte[] clientSecret = clientResult.key().getEncoded();
        try {
            if (encapsulation.length != MlKemUtils.ENCAPSULATION_BYTES
                    || clientSecret.length != MlKemUtils.SHARED_SECRET_BYTES
                    || receiverSecret.length != MlKemUtils.SHARED_SECRET_BYTES
                    || !MessageDigest.isEqual(clientSecret, receiverSecret)) {
                throw new AssertionError("ML-KEM-768 kapsülü veya ortak sır eşleşmesi doğrulanamadı.");
            }

            // Yalnızca sürüm, boyut ve test sonucu yazılır; sır değerleri yazdırılmaz.
            Provider provider = Security.getProvider(MlKemUtils.PROVIDER_NAME);
            System.out.println("INFO: Java " + Runtime.version() + "; provider "
                    + provider.getName() + " " + provider.getVersionStr() + ".");
            System.out.println("PASS: Client-2 local ML-KEM-768 X.509 DER public-key exchange.");
            System.out.println("PASS: Client encapsulation (1088 bytes) and local decapsulation.");
            System.out.println("PASS: Equal 32-byte shared secrets without sending the secret.");
        } finally {
            Arrays.fill(clientSecret, (byte) 0);
            Arrays.fill(receiverSecret, (byte) 0);
        }
    }
}
