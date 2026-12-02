package tests;

import common.crypto.EcdhUtils;
import common.crypto.MlKemUtils;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;
import javax.crypto.KEM;

/** ML-KEM-768 bileşeninin JDK API uyumu, girdi kontrolleri ve kapsül yenilemesi. */
public final class MlKemKeyExchangeTest {
    private MlKemKeyExchangeTest() { }

    public static void main(String[] args) throws Exception {
        providerInteroperability();
        invalidInputs();
        freshEncapsulationAndImplicitRejection();
        System.out.println("PASS: ML-KEM-768 DER exchange and direct JDK KEM interoperability.");
        System.out.println("PASS: 1088-byte encapsulations and equal 32-byte shared secrets.");
        System.out.println("PASS: Invalid DER, key types, parameter sets and capsule lengths rejected.");
        System.out.println("PASS: Fresh encapsulations and implicit rejection for tampered/wrong-key capsules.");
    }

    private static void providerInteroperability() throws Exception {
        // Sarmalayıcının iki ucunu karşılaştırmakla yetinilmez: diğer uç doğrudan JDK API'sidir.
        KEM directKem = KEM.getInstance("ML-KEM", "SunJCE");
        KeyPair receiverKeys = MlKemUtils.generateKeyPair();
        PublicKey decodedPublicKey = MlKemUtils.getPublicKeyFromBytes(receiverKeys.getPublic().getEncoded());
        check(Arrays.equals(decodedPublicKey.getEncoded(), receiverKeys.getPublic().getEncoded()),
                "X.509 DER açık anahtarı değişti");

        KEM.Encapsulated clientResult = MlKemUtils.encapsulate(decodedPublicKey);
        byte[] directSecret = directKem.newDecapsulator(receiverKeys.getPrivate())
                .decapsulate(clientResult.encapsulation()).getEncoded();
        check(clientResult.encapsulation().length == 1088, "Kapsül 1088 byte değil");
        check(clientResult.key().getEncoded().length == 32 && directSecret.length == 32,
                "Ortak sır 32 byte değil");
        check(MessageDigest.isEqual(clientResult.key().getEncoded(), directSecret),
                "Doğrudan JDK API'si istemci kapsülünü açamadı");

        // Ters yönde de bağımsız JDK üretimi, ortak yardımcıyla açılabilmelidir.
        KeyPairGenerator directGenerator = KeyPairGenerator.getInstance("ML-KEM", "SunJCE");
        directGenerator.initialize(NamedParameterSpec.ML_KEM_768);
        KeyPair directKeys = directGenerator.generateKeyPair();
        KEM.Encapsulated directResult = directKem.newEncapsulator(directKeys.getPublic()).encapsulate();
        byte[] utilitySecret = MlKemUtils.decapsulate(directKeys.getPrivate(), directResult.encapsulation())
                .getEncoded();
        check(MessageDigest.isEqual(directResult.key().getEncoded(), utilitySecret),
                "Ortak bileşen doğrudan JDK kapsülünü açamadı");
    }

    private static void invalidInputs() throws Exception {
        for (byte[] encoded : new byte[][] {null, new byte[0], new byte[] {1, 2, 3}}) {
            expectFailure(() -> MlKemUtils.getPublicKeyFromBytes(encoded), "Bozuk DER kabul edildi");
        }

        KeyPair validKeys = MlKemUtils.generateKeyPair();
        byte[] truncatedDer = Arrays.copyOf(validKeys.getPublic().getEncoded(), 20);
        expectFailure(() -> MlKemUtils.getPublicKeyFromBytes(truncatedDer), "Kesilmiş DER kabul edildi");
        expectFailure(() -> MlKemUtils.encapsulate(null), "Boş açık anahtar kabul edildi");
        expectFailure(() -> MlKemUtils.decapsulate(null, new byte[1088]), "Boş özel anahtar kabul edildi");

        KeyPair ecKeys = EcdhUtils.generateKeyPair();
        expectFailure(() -> MlKemUtils.getPublicKeyFromBytes(ecKeys.getPublic().getEncoded()),
                "EC açık anahtarı ML-KEM olarak çözüldü");
        expectFailure(() -> MlKemUtils.encapsulate(ecKeys.getPublic()), "EC anahtarıyla kapsül üretildi");
        expectFailure(() -> MlKemUtils.decapsulate(ecKeys.getPrivate(), new byte[1088]),
                "EC anahtarıyla kapsül açıldı");

        for (NamedParameterSpec parameters : new NamedParameterSpec[] {
                NamedParameterSpec.ML_KEM_512, NamedParameterSpec.ML_KEM_1024}) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM", "SunJCE");
            generator.initialize(parameters);
            KeyPair otherKeys = generator.generateKeyPair();
            expectFailure(() -> MlKemUtils.getPublicKeyFromBytes(otherKeys.getPublic().getEncoded()),
                    "Farklı ML-KEM parametreli DER kabul edildi");
            expectFailure(() -> MlKemUtils.encapsulate(otherKeys.getPublic()),
                    "Farklı ML-KEM parametreleriyle kapsül üretildi");
            expectFailure(() -> MlKemUtils.decapsulate(otherKeys.getPrivate(), new byte[1088]),
                    "Farklı ML-KEM parametreleriyle kapsül açıldı");
        }

        for (byte[] encapsulation : new byte[][] {null, new byte[0], new byte[1087], new byte[1089]}) {
            expectFailure(() -> MlKemUtils.decapsulate(validKeys.getPrivate(), encapsulation),
                    "Yanlış boyutta kapsül kabul edildi");
        }
    }

    private static void freshEncapsulationAndImplicitRejection() throws Exception {
        KeyPair receiverKeys = MlKemUtils.generateKeyPair();
        KEM.Encapsulated firstResult = MlKemUtils.encapsulate(receiverKeys.getPublic());
        KEM.Encapsulated secondResult = MlKemUtils.encapsulate(receiverKeys.getPublic());
        check(!Arrays.equals(firstResult.encapsulation(), secondResult.encapsulation()),
                "Aynı açık anahtarla kapsül yenilenmedi");
        check(!MessageDigest.isEqual(firstResult.key().getEncoded(), secondResult.key().getEncoded()),
                "Aynı açık anahtarla ortak sır yenilenmedi");

        // ML-KEM doğru uzunlukta bozuk kapsülde istisna yerine farklı sır üretir.
        byte[] tamperedCapsule = firstResult.encapsulation();
        tamperedCapsule[0] ^= 1;
        byte[] rejectedSecret = MlKemUtils.decapsulate(receiverKeys.getPrivate(), tamperedCapsule).getEncoded();
        check(rejectedSecret.length == 32
                        && !MessageDigest.isEqual(firstResult.key().getEncoded(), rejectedSecret),
                "Değiştirilmiş kapsül özgün ortak sırrı üretti");

        KeyPair otherReceiverKeys = MlKemUtils.generateKeyPair();
        byte[] wrongKeySecret = MlKemUtils.decapsulate(otherReceiverKeys.getPrivate(),
                firstResult.encapsulation()).getEncoded();
        check(!MessageDigest.isEqual(firstResult.key().getEncoded(), wrongKeySecret),
                "Farklı özel anahtar özgün ortak sırrı üretti");
    }

    @FunctionalInterface
    private interface SecurityAction {
        void run() throws GeneralSecurityException;
    }

    private static void expectFailure(SecurityAction action, String message) throws GeneralSecurityException {
        try {
            action.run();
        } catch (GeneralSecurityException expected) {
            return;
        }
        throw new AssertionError(message);
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
