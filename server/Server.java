package server;

import common.ChatRoom;
import common.FileTransfer;
import common.FileTransferReceiver;
import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import common.crypto.AesSessionFrameCodec;
import common.crypto.ConnectionMode;
import common.crypto.KeyExchangeRegistry;
import common.metrics.CountingStreams;
import common.metrics.HandshakeMetrics;
import common.metrics.MeasurementCsv;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Güvensiz Mod ve dört güvenli anahtar değişimini destekleyen oturum aktarıcısı. */
public final class Server {
    private static final int PORT = 5000;
    private static final Path FILE_DIRECTORY = Path.of(
            System.getProperty("kriptoloji.server.files", "server-files")).toAbsolutePath().normalize();
    private static final Set<Session> clients = ConcurrentHashMap.newKeySet();

    private static final class Session {
        final Socket socket;
        final ObjectOutputStream out;
        final String clientId;
        final String roomName;
        final ConnectionMode mode;
        final byte[] key;

        Session(Socket socket, ObjectOutputStream out, String clientId, String roomName,
                ConnectionMode mode, byte[] key) {
            this.socket = socket;
            this.out = out;
            this.clientId = clientId;
            this.roomName = roomName;
            this.mode = mode;
            this.key = key == null ? null : key.clone();
        }

        boolean isEncrypted() {
            return key != null;
        }

        String unwrap(String wireFrame) throws IOException {
            if (!isEncrypted()) {
                if (AesSessionFrameCodec.isSessionFrame(wireFrame)) {
                    throw new IOException("Güvensiz oturumda beklenmeyen AES oturum zarfı alındı.");
                }
                return wireFrame;
            }
            return AesSessionFrameCodec.decode(wireFrame, key);
        }

        void send(String applicationFrame) throws IOException {
            String wireFrame = isEncrypted()
                    ? AesSessionFrameCodec.encode(applicationFrame, key)
                    : applicationFrame;
            synchronized (out) {
                out.writeUTF(wireFrame);
                out.flush();
            }
        }
    }

    public static void main(String[] args) {
        System.out.println("[DİNLENİYOR] Sunucu " + PORT + " portunda başlatıldı...");
        try (ServerSocket listener = new ServerSocket(PORT)) {
            serve(listener);
        } catch (IOException e) {
            System.err.println("Sunucu başlatılamadı: " + e.getMessage());
        }
    }

    /** Testlerin rastgele portta sunucu başlatabilmesi için kabul döngüsü. */
    public static void serve(ServerSocket listener) throws IOException {
        while (!listener.isClosed()) {
            Socket socket = listener.accept();
            Thread.startVirtualThread(() -> handleClient(socket));
        }
    }

    private static void handleClient(Socket socket) {
        Session session = null;
        try (socket; FileTransferReceiver files = new FileTransferReceiver()) {
            socket.setSoTimeout(5000);
            CountingStreams streams = new CountingStreams(socket);
            ObjectOutputStream out = streams.output();
            ObjectInputStream in = streams.input();
            String metricsPath = System.getProperty(MeasurementCsv.SERVER_PATH_PROPERTY);
            MeasurementCsv.Sample sample = null;
            try (HandshakeMetrics metrics = HandshakeMetrics.begin()) {
                session = completeHandshake(socket, out, in);
                socket.setSoTimeout(0);
                // Diğer gönderimler aynı kilitte ACK'yi bekler; ilk çerçeve daima ACK olur.
                synchronized (out) {
                    clients.add(session);
                    sendHandshakeResult(out, true);
                    metrics.finish();
                    if (metricsPath != null && !metricsPath.isBlank()) {
                        // İlk uygulama verisi çıkmadan sayaçların el sıkışma anlık görüntüsü alınır.
                        sample = MeasurementCsv.capture("server", "UNCLASSIFIED", session.mode,
                                session.roomName, socket, streams, metrics);
                    }
                }
            }
            if (sample != null) {
                try {
                    MeasurementCsv.append(Path.of(metricsPath), sample,
                            System.getProperty(MeasurementCsv.CONDITIONS_PROPERTY, "unspecified"));
                } catch (IOException | java.nio.file.InvalidPathException e) {
                    // Ölçüm dosyası sorunu başarıyla kurulmuş sohbet oturumunu düşürmez.
                    System.err.println("[ÖLÇÜM YAZILAMADI] " + e.getMessage());
                }
            }
            System.out.println("[BAĞLANDI] İstemci: " + session.clientId + " | Oda: " + session.roomName
                    + " | " + session.mode.sessionSummary() + " | Adres: " + socket.getRemoteSocketAddress());

            while (true) {
                String wireFrame = in.readUTF();
                String applicationFrame = session.unwrap(wireFrame);
                Message message = SecureFrameCodec.validateForRelay(applicationFrame);
                if (message != null) validateFilePacket(message, files);
                relay(applicationFrame, message, session);
            }
        } catch (IOException | RuntimeException e) {
            String identity = session == null ? "Kimlik belirlenemedi"
                    : "İstemci: " + session.clientId + " | Oda: " + session.roomName;
            String reason = e.getMessage() == null ? "İstemci bağlantıyı kapattı." : e.getMessage();
            System.out.println("[BAĞLANTI KAPANDI] " + identity + " | Adres: "
                    + socket.getRemoteSocketAddress() + " | " + reason);
        } finally {
            if (session != null) clients.remove(session);
        }
    }

    private static Session completeHandshake(Socket socket, ObjectOutputStream out,
                                             ObjectInputStream in) throws IOException {
        try {
            socket.setSoTimeout(5000);
            Message selection = SecureFrameCodec.decode(in.readUTF());
            if (selection.type() != MessageType.KEY_EXCHANGE_INIT
                    || !(selection.payload() instanceof byte[] modeBytes)
                    || selection.senderId() == null || selection.senderId().isBlank()) {
                throw new IOException("Bağlantı modu ve istemci kimliği gerekli.");
            }
            ConnectionMode mode = ConnectionMode.fromWireBytes(modeBytes);
            String roomName = selection.roomName() == null ? ChatRoom.DEFAULT_NAME
                    : ChatRoom.normalizeName(selection.roomName());
            byte[] key = mode.isSecure()
                    ? KeyExchangeRegistry.get(mode.keyExchangeMethod())
                            .performServerHandshake(in, out, selection.senderId())
                    : null;

            return new Session(socket, out, selection.senderId(), roomName, mode, key);
        } catch (Exception e) {
            try { sendHandshakeResult(out, false); } catch (IOException ignored) { }
            if (e instanceof IOException io) throw io;
            throw new IOException("Anahtar değişimi doğrulanamadı.", e);
        }
    }

    private static void sendHandshakeResult(ObjectOutputStream out, boolean accepted) throws IOException {
        Message result = new Message(accepted ? MessageType.HANDSHAKE_SUCCESS : MessageType.HANDSHAKE_FAILED,
                new byte[0]);
        out.writeUTF(SecureFrameCodec.encode(result));
        out.flush();
    }

    private static void validateFilePacket(Message message, FileTransferReceiver files) throws IOException {
        switch (message.type()) {
            case FILE_START -> files.start((FileTransfer.Start) message.payload());
            case FILE_CHUNK -> files.append((FileTransfer.Chunk) message.payload());
            case FILE_END -> {
                try (FileTransferReceiver.ReceivedFile received = files.finish((FileTransfer.End) message.payload())) {
                    Files.createDirectories(FILE_DIRECTORY);
                    Path destination = FILE_DIRECTORY.resolve(received.metadata().fileId() + ".pdf");
                    received.saveTo(destination);
                    System.out.println("[PDF TAMAMLANDI] " + received.metadata().fileName() + " | "
                            + received.metadata().size() + " byte | " + destination);
                }
            }
            default -> { }
        }
    }

    private static void relay(String applicationFrame, Message message, Session sender) throws IOException {
        for (Session recipient : clients) {
            // Oturumun odası, parola korumalı metin ve PDF dahil her çerçeveyi sınırlar.
            if (recipient == sender || !sender.roomName.equals(recipient.roomName)) continue;
            if (message != null && message.targetId() != null && !message.targetId().equals(recipient.clientId)) continue;
            recipient.send(applicationFrame);
        }
    }
}
