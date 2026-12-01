package common.crypto;

import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/** İki istemci aynı yöntem seçimi ve ACK sırasını kullanarak oturum açar. */
public final class SessionHandshake {
    private SessionHandshake() { }

    /** ACK alınmadan anahtar dönmez; çağıran henüz veri gönderimine açılmaz. */
    public static byte[] connect(ObjectInputStream in, ObjectOutputStream out,
            String clientId, KeyExchangeMethod method) throws IOException {
        Objects.requireNonNull(method, "Anahtar değişim yöntemi gerekli.");
        Message selection = new Message(MessageType.KEY_EXCHANGE_INIT, clientId, "Server",
                method.name().getBytes(StandardCharsets.US_ASCII), null);
        out.writeUTF(SecureFrameCodec.encode(selection));
        out.flush();

        byte[] sessionKey = KeyExchangeRegistry.get(method).performClientHandshake(in, out, clientId);

        Message acknowledgement = SecureFrameCodec.decode(in.readUTF());
        if (acknowledgement.type() != MessageType.HANDSHAKE_SUCCESS) {
            throw new IOException(acknowledgement.type() == MessageType.HANDSHAKE_FAILED
                    ? "Sunucu " + method + " el sıkışmasını reddetti."
                    : "Sunucudan " + method + " el sıkışma ACK'i alınamadı.");
        }
        return sessionKey;
    }
}