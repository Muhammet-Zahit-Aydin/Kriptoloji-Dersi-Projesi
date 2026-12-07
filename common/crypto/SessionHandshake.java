package common.crypto;

import common.ChatRoom;
import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.Objects;

/** İki istemci aynı yöntem seçimi ve ACK sırasını kullanarak oturum açar. */
public final class SessionHandshake {
    private SessionHandshake() { }

    /** Güvenli anahtar değişim yöntemleri için mevcut imzayı korur. */
    public static byte[] connect(ObjectInputStream in, ObjectOutputStream out,
            String clientId, KeyExchangeMethod method) throws IOException {
        Objects.requireNonNull(method, "Anahtar değişim yöntemi gerekli.");
        return connect(in, out, clientId, ConnectionMode.fromKeyExchange(method));
    }

    /**
     * Güvensiz Mod veya dört güvenli yöntemle oturum kurar; ACK alınmadan dönmez.
     * Güvensiz Mod'da null, güvenli yöntemlerde 16 byte AES-128 oturum anahtarı döner.
     */
    public static byte[] connect(ObjectInputStream in, ObjectOutputStream out,
            String clientId, ConnectionMode mode) throws IOException {
        return connect(in, out, clientId, mode, ChatRoom.DEFAULT_NAME);
    }

    /** Oda bağlantı başında seçilir; oturum boyunca aynı odada kalınır. */
    public static byte[] connect(ObjectInputStream in, ObjectOutputStream out,
            String clientId, ConnectionMode mode, String roomName) throws IOException {
        Objects.requireNonNull(mode, "Bağlantı modu gerekli.");
        String selectedRoom = ChatRoom.normalizeName(roomName);
        Message selection = new Message(MessageType.KEY_EXCHANGE_INIT, clientId, "Server",
                mode.wireBytes(), null, selectedRoom);
        out.writeUTF(SecureFrameCodec.encode(selection));
        out.flush();

        byte[] sessionKey = mode.isSecure()
                ? KeyExchangeRegistry.get(mode.keyExchangeMethod()).performClientHandshake(in, out, clientId)
                : null;

        Message acknowledgement = SecureFrameCodec.decode(in.readUTF());
        if (acknowledgement.type() != MessageType.HANDSHAKE_SUCCESS) {
            throw new IOException(acknowledgement.type() == MessageType.HANDSHAKE_FAILED
                    ? "Sunucu " + mode + " oturumunu reddetti."
                    : "Sunucudan " + mode + " el sıkışma ACK'i alınamadı.");
        }
        return sessionKey;
    }
}
