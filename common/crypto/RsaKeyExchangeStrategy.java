package common.crypto;

import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import common.metrics.HandshakeMetrics;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.SecureRandom;

public final class RsaKeyExchangeStrategy implements KeyExchangeStrategy {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int AES_KEY_BYTES = 16;

    @Override
    public KeyExchangeMethod method() {
        return KeyExchangeMethod.RSA_2048;
    }

    @Override
    public byte[] performClientHandshake(ObjectInputStream in, ObjectOutputStream out, String clientId)
            throws IOException {
        try {
            Message publicKeyMessage = SecureFrameCodec.decode(in.readUTF());
            if (publicKeyMessage.type() != MessageType.RSA_PUB_KEY_EXCHANGE
                    || !(publicKeyMessage.payload() instanceof byte[] encodedKey)) {
                throw new IOException("Sunucu RSA açık anahtarını göndermedi.");
            }

            PublicKey publicKey = RsaCryptoService.getPublicKeyFromBase64(
                    new String(encodedKey, StandardCharsets.UTF_8));
            byte[] sessionKey = new byte[AES_KEY_BYTES];
            RANDOM.nextBytes(sessionKey);
            byte[] protectedKey = RsaCryptoService.encryptAesKey(sessionKey, publicKey);

            Message keyMessage = new Message(MessageType.AES_KEY_EXCHANGE, clientId, "Server", protectedKey, null);
            out.writeUTF(SecureFrameCodec.encode(keyMessage));
            out.flush();
            return sessionKey;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("RSA el sıkışması başarısız.", e);
        }
    }

    @Override
    public byte[] performServerHandshake(ObjectInputStream in, ObjectOutputStream out, String clientId)
            throws IOException {
        try {
            RsaCryptoService rsa = new RsaCryptoService();
            HandshakeMetrics.keyGeneration(() -> {
                rsa.generateKeyPair();
                return rsa;
            });
            out.writeUTF(SecureFrameCodec.encode(new Message(
                    MessageType.RSA_PUB_KEY_EXCHANGE,
                    rsa.getPublicKeyAsBase64().getBytes(StandardCharsets.UTF_8))));
            out.flush();

            byte[] encryptedKey = KeyExchangeStrategy.readClientKey(in, MessageType.AES_KEY_EXCHANGE, clientId);
            byte[] key = rsa.decryptAesKey(encryptedKey);
            if (key.length != AES_KEY_BYTES) {
                throw new IOException("AES oturum anahtarı 128 bit olmalı.");
            }
            return key;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Sunucu RSA el sıkışması başarısız.", e);
        }
    }
}
