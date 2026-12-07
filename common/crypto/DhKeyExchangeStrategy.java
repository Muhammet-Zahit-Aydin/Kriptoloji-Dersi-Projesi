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

public final class DhKeyExchangeStrategy implements KeyExchangeStrategy {
    @Override
    public KeyExchangeMethod method() {
        return KeyExchangeMethod.DH_2048;
    }

    @Override
    public byte[] performClientHandshake(ObjectInputStream in, ObjectOutputStream out, String clientId)
            throws IOException {
        byte[] sharedSecret = null;
        try {
            Message response = SecureFrameCodec.decode(in.readUTF());
            if (response.type() != MessageType.DH_PUB_KEY_EXCHANGE
                    || !(response.payload() instanceof byte[] encodedPublicKey)) {
                throw new IOException("Sunucu DH açık anahtarını göndermedi.");
            }

            PublicKey serverPublicKey = DiffieHellmanUtils.getPublicKeyFromBytes(encodedPublicKey);
            KeyPair clientKeys = HandshakeMetrics.keyGeneration(DiffieHellmanUtils::generateDHKeyPair);
            sharedSecret = DiffieHellmanUtils.computeSharedSecret(clientKeys.getPrivate(), serverPublicKey);
            byte[] sessionKey = DiffieHellmanUtils.deriveAes128Key(sharedSecret).getEncoded();

            Message publicKey = new Message(MessageType.DH_PUB_KEY_EXCHANGE, clientId, "Server",
                    clientKeys.getPublic().getEncoded(), null);
            out.writeUTF(SecureFrameCodec.encode(publicKey));
            out.flush();
            return sessionKey;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("DH el sıkışması başarısız.", e);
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
            KeyPair serverKeys = HandshakeMetrics.keyGeneration(DiffieHellmanUtils::generateDHKeyPair);
            out.writeUTF(SecureFrameCodec.encode(new Message(
                    MessageType.DH_PUB_KEY_EXCHANGE,
                    serverKeys.getPublic().getEncoded())));
            out.flush();

            byte[] encodedKey = KeyExchangeStrategy.readClientKey(in, MessageType.DH_PUB_KEY_EXCHANGE, clientId);
            PublicKey clientKey = DiffieHellmanUtils.getPublicKeyFromBytes(encodedKey);
            sharedSecret = DiffieHellmanUtils.computeSharedSecret(serverKeys.getPrivate(), clientKey);
            return DiffieHellmanUtils.deriveAes128Key(sharedSecret).getEncoded();
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Sunucu DH el sıkışması başarısız.", e);
        } finally {
            if (sharedSecret != null) {
                Arrays.fill(sharedSecret, (byte) 0);
            }
        }
    }
}
