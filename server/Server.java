package server;

import common.ChatRoom;
import common.FileTransfer;
import common.FileTransferReceiver;
import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import common.ServerLogger;
import common.crypto.AesSessionFrameCodec;
import common.crypto.ConnectionMode;
import common.crypto.KeyExchangeRegistry;
import common.metrics.CountingStreams;
import common.metrics.HandshakeMetrics;
import common.metrics.MeasurementCsv;

import java.io.EOFException;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Güvensiz Mod ve dört güvenli anahtar değişimini destekleyen oturum aktarıcısı. */
public final class Server {
    private static final int PORT = 5000;
    private static final int HANDSHAKE_TIMEOUT_MS = 5000;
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

        void sendControl(MessageType type, String detail) {
            try {
                Message control = new Message(type, "Server", clientId, detail, null, roomName);
                send(SecureFrameCodec.encode(control));
            } catch (IOException ignored) { }
        }

        void closeQuietly() {
            try {
                socket.close();
            } catch (IOException ignored) { }
        }
    }

    public static void main(String[] args) {
        ServerLogger.info("SUNUCU", "Port " + PORT + " üzerinde dinleniyor.");
        try (ServerSocket listener = new ServerSocket(PORT)) {
            serve(listener);
        } catch (IOException e) {
            ServerLogger.error("SUNUCU", "Başlatılamadı: " + e.getMessage());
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
        FileTransferReceiver files = new FileTransferReceiver();
        try (socket; files) {
            socket.setSoTimeout(HANDSHAKE_TIMEOUT_MS);
            CountingStreams streams = new CountingStreams(socket);
            ObjectOutputStream out = streams.output();
            ObjectInputStream in = streams.input();
            String metricsPath = System.getProperty(MeasurementCsv.SERVER_PATH_PROPERTY);
            MeasurementCsv.Sample sample = null;

            try (HandshakeMetrics metrics = HandshakeMetrics.begin()) {
                session = completeHandshake(socket, out, in);
                socket.setSoTimeout(0);

                // Yeniden bağlantı: aynı istemci kimliğine ait eski oturumu temizle.
                evictPreviousSession(session);

                synchronized (out) {
                    clients.add(session);
                    sendHandshakeResult(out, true);
                    metrics.finish();
                    if (metricsPath != null && !metricsPath.isBlank()) {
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
                    ServerLogger.warn("ÖLÇÜM", "Kayıt yazılamadı: " + e.getMessage());
                }
            }

            ServerLogger.info("BAĞLANDI", "İstemci=" + session.clientId + " | Oda=" + session.roomName
                    + " | Mod=" + session.mode.sessionSummary() + " | Adres=" + socket.getRemoteSocketAddress());

            while (true) {
                String wireFrame = in.readUTF();
                processFrame(wireFrame, session, files);
            }
        } catch (SocketTimeoutException e) {
            logDisconnect(session, socket, "El sıkışma zaman aşımına uğradı.");
        } catch (EOFException | SocketException e) {
            logDisconnect(session, socket, "İstemci bağlantıyı kapattı.");
        } catch (IOException | RuntimeException e) {
            String reason = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            logDisconnect(session, socket, reason);
        } finally {
            if (session != null) {
                boolean interruptedPdf = files.isActive();
                FileTransfer.Start interruptedMeta = files.metadata();
                try {
                    files.abort();
                } catch (IOException e) {
                    ServerLogger.warn("PDF", "Yarım dosya temizlenemedi: " + e.getMessage());
                }
                clients.remove(session);
                if (interruptedPdf) {
                    String fileName = interruptedMeta != null ? interruptedMeta.fileName() : "bilinmeyen.pdf";
                    ServerLogger.warn("PDF_İPTAL", "İstemci koptu, yarım PDF temizlendi: " + fileName
                            + " | İstemci=" + session.clientId);
                    notifyRoomError(session, "PDF aktarımı yarıda kesildi (" + fileName + "); dosya tamamlanmadı.");
                }
            }
        }
    }

    private static void processFrame(String wireFrame, Session session, FileTransferReceiver files)
            throws IOException {
        String applicationFrame;
        try {
            applicationFrame = session.unwrap(wireFrame);
        } catch (IOException e) {
            ServerLogger.warn("PAKET", "Oturum zarfı çözülemedi | İstemci=" + session.clientId
                    + " | " + e.getMessage());
            session.sendControl(MessageType.ERROR, "Oturum paketi doğrulanamadı: " + e.getMessage());
            throw e;
        }

        Message message;
        try {
            message = SecureFrameCodec.validateForRelay(applicationFrame);
        } catch (IOException | IllegalArgumentException e) {
            ServerLogger.warn("PAKET", "Bozuk/eksik paket reddedildi | İstemci=" + session.clientId
                    + " | " + e.getMessage());
            session.sendControl(MessageType.ERROR, "Geçersiz veya bozuk paket: " + e.getMessage());
            return;
        }

        if (message != null && isFileMessage(message.type())) {
            handleFilePacket(applicationFrame, message, session, files);
            return;
        }

        if (!relay(applicationFrame, message, session)) {
            String target = message != null ? message.targetId() : null;
            if (target != null) {
                ServerLogger.warn("HEDEF", "Hedef bulunamadı | Gönderen=" + session.clientId
                        + " | Hedef=" + target + " | Oda=" + session.roomName);
                session.sendControl(MessageType.ERROR,
                        "Hedef istemci bulunamadı veya aynı odada değil: " + target);
            }
        }
    }

    private static boolean isFileMessage(MessageType type) {
        return type == MessageType.FILE_START
                || type == MessageType.FILE_CHUNK
                || type == MessageType.FILE_END;
    }

    private static void handleFilePacket(String applicationFrame, Message message, Session session,
                                         FileTransferReceiver files) {
        boolean wasActive = files.isActive();
        try {
            switch (message.type()) {
                case FILE_START -> files.start((FileTransfer.Start) message.payload());
                case FILE_CHUNK -> files.append((FileTransfer.Chunk) message.payload());
                case FILE_END -> {
                    try (FileTransferReceiver.ReceivedFile received = files.finish((FileTransfer.End) message.payload())) {
                        Files.createDirectories(FILE_DIRECTORY);
                        Path destination = FILE_DIRECTORY.resolve(received.metadata().fileId() + ".pdf");
                        received.saveTo(destination);
                        ServerLogger.info("PDF", "Tamamlandı: " + received.metadata().fileName()
                                + " (" + received.metadata().size() + " byte) | " + destination);
                        boolean delivered = relay(applicationFrame, message, session);
                        if (!delivered && message.targetId() != null) {
                            session.sendControl(MessageType.ERROR,
                                    "PDF doğrulandı ancak hedef istemci odada değil: " + message.targetId());
                        } else {
                            session.sendControl(MessageType.ACK,
                                    "PDF aktarımı tamamlandı: " + received.metadata().fileName());
                        }
                    }
                    return;
                }
                default -> { }
            }

            if (!relay(applicationFrame, message, session) && message.targetId() != null) {
                files.abort();
                session.sendControl(MessageType.ERROR,
                        "PDF hedefi odada bulunamadı, aktarım iptal edildi: " + message.targetId());
            }
        } catch (IOException | RuntimeException e) {
            ServerLogger.warn("PDF_HATA", "Aktarım başarısız | İstemci=" + session.clientId
                    + " | " + e.getMessage());
            try {
                files.abort();
            } catch (IOException ignored) { }
            session.sendControl(MessageType.ERROR, "PDF aktarımı başarısız: " + e.getMessage());
            if (wasActive || message.type() == MessageType.FILE_START) {
                notifyRoomError(session, "Gelen PDF aktarımı hata nedeniyle iptal edildi: " + e.getMessage());
            }
        }
    }

    private static void evictPreviousSession(Session incoming) {
        for (Session existing : clients) {
            if (existing != incoming && incoming.clientId.equals(existing.clientId)) {
                clients.remove(existing);
                ServerLogger.warn("YENİDEN_BAĞLANTI", "Eski oturum kapatılıyor | İstemci="
                        + existing.clientId + " | EskiOda=" + existing.roomName
                        + " -> YeniOda=" + incoming.roomName);
                existing.sendControl(MessageType.ERROR, "Aynı kimlikle yeni bir bağlantı kuruldu.");
                existing.closeQuietly();
            }
        }
    }

    private static Session completeHandshake(Socket socket, ObjectOutputStream out,
                                             ObjectInputStream in) throws IOException {
        try {
            socket.setSoTimeout(HANDSHAKE_TIMEOUT_MS);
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
            ServerLogger.warn("HANDSHAKE", "Başarısız | Adres=" + socket.getRemoteSocketAddress()
                    + " | " + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()));
            try {
                sendHandshakeResult(out, false);
            } catch (IOException ignored) { }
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

    private static boolean relay(String applicationFrame, Message message, Session sender) {
        boolean delivered = false;
        for (Session recipient : clients) {
            if (recipient == sender || !sender.roomName.equals(recipient.roomName)) continue;
            if (message != null && message.targetId() != null
                    && !message.targetId().equals(recipient.clientId)) continue;
            try {
                recipient.send(applicationFrame);
                delivered = true;
            } catch (IOException e) {
                ServerLogger.warn("İLETİM", "Alıcıya yazılamadı, oturum kapatılıyor | Alıcı="
                        + recipient.clientId + " | " + e.getMessage());
                clients.remove(recipient);
                recipient.closeQuietly();
            }
        }
        return delivered;
    }

    private static void notifyRoomError(Session sender, String detail) {
        for (Session recipient : clients) {
            if (recipient == sender || !sender.roomName.equals(recipient.roomName)) continue;
            recipient.sendControl(MessageType.ERROR, detail);
        }
    }

    private static void logDisconnect(Session session, Socket socket, String reason) {
        String identity = session == null
                ? "Kimlik=belirlenemedi"
                : "İstemci=" + session.clientId + " | Oda=" + session.roomName;
        ServerLogger.info("KAPANDI", identity + " | Adres=" + socket.getRemoteSocketAddress()
                + " | Neden=" + reason);
    }
}