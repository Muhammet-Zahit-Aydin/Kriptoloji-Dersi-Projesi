package common.crypto;

import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import common.metrics.HandshakeMetrics;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;
import javax.crypto.KEM;

/** ML-KEM-768 kapsülleme/decapsulation ve AES-128 oturum anahtarı kurulumu. */
public final class MlKemKeyExchangeStrategy implements KeyExchangeStrategy {
    private static final String CONFIRM_PREFIX = "ML-KEM-768-CONFIRM:";

    @Override
    public KeyExchangeMethod method() {
        return KeyExchangeMethod.ML_KEM_768;
    }

    @Override
    public byte[] performClientHandshake(ObjectInputStream in, ObjectOutputStream out, String clientId)
            throws IOException {
        byte[] sharedSecret = null;
        try {
            Message response = SecureFrameCodec.decode(in.readUTF());
            if (response.type() != MessageType.ML_KEM_PUB_KEY_EXCHANGE
                    || !(response.payload() instanceof byte[] encodedPublicKey)) {
                throw new IOException("Sunucu ML-KEM-768 açık anahtarını göndermedi.");
            }

            PublicKey serverPublicKey = MlKemUtils.getPublicKeyFromBytes(encodedPublicKey);
            KEM.Encapsulated encapsulated = MlKemUtils.encapsulate(serverPublicKey);
            sharedSecret = encapsulated.key().getEncoded();
            byte[] sessionKey = MlKemUtils.deriveAes128Key(sharedSecret).getEncoded();

            Message capsuleMessage = new Message(
                    MessageType.ML_KEM_CAPSULE_EXCHANGE,
                    clientId,
                    "Server",
                    encapsulated.encapsulation(),
                    null);
            out.writeUTF(SecureFrameCodec.encode(capsuleMessage));
            // Implicit rejection durumunu ACK öncesi yakalamak için oturum anahtarıyla doğrulama zarfı gönder.
            out.writeUTF(AesSessionFrameCodec.encode(confirmationToken(clientId), sessionKey));
            out.flush();
            return sessionKey;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("ML-KEM-768 el sıkışması başarısız.", e);
        } finally {
            if (sharedSecret != null) {
                Arrays.fill(sharedSecret, (byte) 0);
            }
        }
    }

    @Override
    public byte[] performServerHandshake(ObjectInputStream in, ObjectOutputStream out, String clientId)
            throws IOException {
        byte[] sharedSecret = null;
        try {
            KeyPair serverKeys = HandshakeMetrics.keyGeneration(MlKemUtils::generateKeyPair);
            out.writeUTF(SecureFrameCodec.encode(new Message(
                    MessageType.ML_KEM_PUB_KEY_EXCHANGE,
                    serverKeys.getPublic().getEncoded())));
            out.flush();

            byte[] capsule = KeyExchangeStrategy.readClientKey(
                    in, MessageType.ML_KEM_CAPSULE_EXCHANGE, clientId);
            sharedSecret = MlKemUtils.decapsulate(serverKeys.getPrivate(), capsule).getEncoded();
            byte[] sessionKey = MlKemUtils.deriveAes128Key(sharedSecret).getEncoded();

            String confirmed = AesSessionFrameCodec.decode(in.readUTF(), sessionKey);
            if (!confirmationToken(clientId).equals(confirmed)) {
                throw new IOException("ML-KEM-768 oturum anahtarı doğrulaması uyuşmadı.");
            }
            return sessionKey;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Sunucu ML-KEM-768 decapsulation başarısız.", e);
        } finally {
            if (sharedSecret != null) {
                Arrays.fill(sharedSecret, (byte) 0);
            }
        }
    }

    private static String confirmationToken(String clientId) {
        return CONFIRM_PREFIX + clientId;
    }
}
