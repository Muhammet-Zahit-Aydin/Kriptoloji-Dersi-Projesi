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

public final class EcdhKeyExchangeStrategy implements KeyExchangeStrategy {
    @Override
    public KeyExchangeMethod method() {
        return KeyExchangeMethod.ECDH_P256;
    }

    @Override
    public byte[] performClientHandshake(ObjectInputStream in, ObjectOutputStream out, String clientId)
            throws IOException {
        byte[] sharedSecret = null;
        try {
            Message response = SecureFrameCodec.decode(in.readUTF());
            if (response.type() != MessageType.ECDH_PUB_KEY_EXCHANGE
                    || !(response.payload() instanceof byte[] encodedPublicKey)) {
                throw new IOException("Sunucu ECDH açık anahtarını göndermedi.");
            }

            PublicKey serverPublicKey = EcdhUtils.getPublicKeyFromBytes(encodedPublicKey);
            KeyPair clientKeys = HandshakeMetrics.keyGeneration(EcdhUtils::generateKeyPair);
            sharedSecret = EcdhUtils.computeSharedSecret(clientKeys.getPrivate(), serverPublicKey);
            byte[] sessionKey = EcdhUtils.deriveAes128Key(sharedSecret).getEncoded();

            Message publicKey = new Message(MessageType.ECDH_PUB_KEY_EXCHANGE, clientId, "Server",
                    clientKeys.getPublic().getEncoded(), null);
            out.writeUTF(SecureFrameCodec.encode(publicKey));
            out.flush();
            return sessionKey;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("ECDH el sıkışması başarısız.", e);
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
            KeyPair serverKeys = HandshakeMetrics.keyGeneration(EcdhUtils::generateKeyPair);
            out.writeUTF(SecureFrameCodec.encode(new Message(
                    MessageType.ECDH_PUB_KEY_EXCHANGE,
                    serverKeys.getPublic().getEncoded())));
            out.flush();

            byte[] encodedKey = KeyExchangeStrategy.readClientKey(in, MessageType.ECDH_PUB_KEY_EXCHANGE, clientId);
            PublicKey clientKey = EcdhUtils.getPublicKeyFromBytes(encodedKey);
            sharedSecret = EcdhUtils.computeSharedSecret(serverKeys.getPrivate(), clientKey);
            return EcdhUtils.deriveAes128Key(sharedSecret).getEncoded();
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Sunucu ECDH el sıkışması başarısız.", e);
        } finally {
            if (sharedSecret != null) {
                Arrays.fill(sharedSecret, (byte) 0);
            }
        }
    }
}
