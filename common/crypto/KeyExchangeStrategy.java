package common.crypto;

import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;

/** RSA, DH ve ECDH el sıkışmalarını ortak arayüzde birleştirir. */
public interface KeyExchangeStrategy {
    KeyExchangeMethod method();

    /** İstemci tarafında 16 byte AES-128 oturum anahtarını kurar (ACK öncesi). */
    byte[] performClientHandshake(ObjectInputStream in, ObjectOutputStream out, String clientId) throws IOException;

    /** Sunucu tarafında 16 byte AES-128 oturum anahtarını kurar (ACK öncesi). */
    byte[] performServerHandshake(ObjectInputStream in, ObjectOutputStream out, String clientId) throws IOException;

    /** Sunucu tarafında istemciden beklenen anahtar paketini doğrulayarak okur. */
    static byte[] readClientKey(ObjectInputStream in, MessageType expectedType, String clientId) throws IOException {
        Message request = SecureFrameCodec.decode(in.readUTF());
        if (request.type() != expectedType
                || !(request.payload() instanceof byte[] key)
                || !clientId.equals(request.senderId())) {
            throw new IOException("Beklenen istemci anahtar paketi alınamadı: " + expectedType);
        }
        return key;
    }
}