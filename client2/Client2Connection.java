package client2;

import common.ChatRoom;
import common.FileTransfer;
import common.FileTransferReceiver;
import common.FileTransferSender;
import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import common.crypto.AesSessionFrameCodec;
import common.crypto.ConnectionMode;
import common.crypto.CryptoMode;
import common.crypto.KeyExchangeMethod;
import common.crypto.SessionHandshake;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.UTFDataFormatException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Path;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;

/** Client-2 bağlantısını, oturum kurulumunu ve metin/PDF taşımasını yönetir. */
public final class Client2Connection implements AutoCloseable {
    public static final String CLIENT_ID = "Client2";
    private static final int TIMEOUT_MS = 5000;

    private final Socket socket;
    private final ObjectOutputStream out;
    private final ObjectInputStream in;
    private final Listener listener;
    private final CryptoMode cryptoMode;
    private final String password;
    private final ConnectionMode connectionMode;
    private final byte[] sessionKey;

    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicBoolean receiving = new AtomicBoolean();
    private final AtomicBoolean fileSending = new AtomicBoolean();
    private final FileTransferReceiver fileReceiver = new FileTransferReceiver();

    /** Bildirimler ağ iş parçacığından gelir; Swing'e aktarımı arayüz sınıfı yapar. */
    public interface Listener {
        void onMessage(Message message);
        void onDisconnected(String reason);

        default void onFileProgress(FileTransfer.Start file, long receivedBytes) { }

        default void onFileReceived(FileTransferReceiver.ReceivedFile file) {
            try {
                file.close();
            } catch (IOException ignored) { }
        }
    }

    private Client2Connection(Socket socket, ObjectOutputStream out, ObjectInputStream in,
            Listener listener, CryptoMode mode, String password,
            ConnectionMode connectionMode, byte[] sessionKey) {
        this.socket = socket;
        this.out = out;
        this.in = in;
        this.listener = listener;
        this.cryptoMode = mode;
        this.password = password;
        this.connectionMode = connectionMode;
        this.sessionKey = sessionKey == null ? null : sessionKey.clone();
    }

    /** Varsayılan akış: DH-2048 oturumu, metne ek parola şifrelemesi yok. */
    public static Client2Connection connect(String host, int port, Listener listener) throws IOException {
        return connect(host, port, listener, CryptoMode.INSECURE, null);
    }

    public static Client2Connection connect(String host, int port, Listener listener,
            CryptoMode mode, String password) throws IOException {
        return connect(host, port, listener, mode, password, KeyExchangeMethod.DH_2048);
    }

    public static Client2Connection connect(String host, int port, Listener listener,
            CryptoMode mode, String password, KeyExchangeMethod method) throws IOException {
        Objects.requireNonNull(method, "Anahtar değişim yöntemi gerekli.");
        return connect(host, port, listener, mode, password, ConnectionMode.fromKeyExchange(method));
    }

    /** Başarılı oturum seçimi ve ACK tamamlanmadan kullanılabilir bağlantı dönmez. */
    public static Client2Connection connect(String host, int port, Listener listener,
            CryptoMode mode, String password, ConnectionMode connectionMode) throws IOException {
        return connect(host, port, listener, mode, password, connectionMode, ChatRoom.DEFAULT_NAME);
    }

    /** Arayüzde seçilen oda ortak oturum protokolüyle sunucuya iletilir. */
    public static Client2Connection connect(String host, int port, Listener listener,
            CryptoMode mode, String password, ConnectionMode connectionMode, String roomName) throws IOException {
        Objects.requireNonNull(listener, "listener");
        Objects.requireNonNull(connectionMode, "Bağlantı modu gerekli.");
        String selectedRoom = ChatRoom.normalizeName(roomName);
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Sunucu IP/adresi boş olamaz.");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port 1-65535 arasında olmalıdır.");
        }

        CryptoMode selected = mode == null ? CryptoMode.INSECURE : mode;
        if (selected != CryptoMode.INSECURE && (password == null || password.isBlank())) {
            throw new IllegalArgumentException("Şifreli mod için parola gerekli.");
        }

        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host.trim(), port), TIMEOUT_MS);
            socket.setSoTimeout(TIMEOUT_MS);

            ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream());
            out.flush();
            ObjectInputStream in = new ObjectInputStream(socket.getInputStream());
            byte[] sessionKey = SessionHandshake.connect(in, out, CLIENT_ID, connectionMode, selectedRoom);

            socket.setSoTimeout(0);
            return new Client2Connection(socket, out, in, listener, selected, password, connectionMode, sessionKey);
        } catch (IOException | RuntimeException e) {
            closeSocket(socket);
            throw e;
        }
    }

    public ConnectionMode connectionMode() {
        return connectionMode;
    }

    public boolean isSessionEncrypted() {
        return sessionKey != null;
    }

    /** Aynı bağlantı için yalnızca bir alım döngüsü başlatılır. */
    public void startReceiving() {
        if (!closed.get() && receiving.compareAndSet(false, true)) {
            Thread.startVirtualThread(this::receiveLoop);
        }
    }

    public void sendText(String text) throws IOException {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException("Boş mesaj gönderilemez.");
        }

        String frame;
        try {
            // Boş hedef, aynı odadaki diğer bağlantılara yayın anlamına gelir.
            Message message = new Message(MessageType.TEXT, CLIENT_ID, null, text, null);
            String applicationFrame = SecureFrameCodec.encode(message, cryptoMode, password);
            frame = wrapSessionFrame(applicationFrame);
        } catch (IllegalArgumentException e) {
            if (e.getCause() instanceof UTFDataFormatException) {
                throw frameLimitError();
            }
            throw new IOException("Metin kodlanamadı: " + e.getMessage(), e);
        }
        writeFrame(frame);
    }

    /** PDF parçalama/ilerleme davranışı ortak göndericide kalır. */
    public void sendPdf(Path path, BiConsumer<FileTransfer.Start, Long> progress) throws IOException {
        Objects.requireNonNull(progress, "progress");
        if (!fileSending.compareAndSet(false, true)) {
            throw new IOException("Bir PDF zaten gönderiliyor.");
        }

        AtomicBoolean started = new AtomicBoolean();
        try {
            FileTransfer.Start metadata = FileTransferSender.inspect(path);
            FileTransferSender.send(path, metadata, CLIENT_ID, null, message -> {
                started.set(true);
                String applicationFrame = SecureFrameCodec.encode(message);
                writeFrame(wrapSessionFrame(applicationFrame));
            }, bytes -> progress.accept(metadata, bytes));
        } catch (IOException e) {
            if (started.get()) {
                disconnect("PDF gönderimi yarıda kesildi: " + e.getMessage());
            }
            throw e;
        } finally {
            fileSending.set(false);
        }
    }

    private String wrapSessionFrame(String applicationFrame) throws IOException {
        return sessionKey == null
                ? applicationFrame
                : AesSessionFrameCodec.encode(applicationFrame, sessionKey);
    }

    private String unwrapSessionFrame(String wireFrame) throws IOException {
        if (sessionKey == null) {
            if (AesSessionFrameCodec.isSessionFrame(wireFrame)) {
                throw new IOException("Güvensiz oturumda beklenmeyen AES oturum zarfı alındı.");
            }
            return wireFrame;
        }
        return AesSessionFrameCodec.decode(wireFrame, sessionKey);
    }

    private void writeFrame(String frame) throws IOException {
        try (DataOutputStream check = new DataOutputStream(new ByteArrayOutputStream())) {
            check.writeUTF(frame);
        } catch (UTFDataFormatException e) {
            throw frameLimitError();
        }

        try {
            synchronized (out) {
                if (closed.get()) {
                    throw new IOException("Sunucu bağlantısı kapalı.");
                }
                out.writeUTF(frame);
                out.flush();
            }
        } catch (IOException e) {
            disconnect("Mesaj gönderilemedi: " + e.getMessage());
            throw e;
        }
    }

    private static UTFDataFormatException frameLimitError() {
        return new UTFDataFormatException("Mesaj 65.535 byte taşıma sınırını aşıyor. Daha kısa bir metin girin.");
    }

    private void receiveLoop() {
        try {
            while (!closed.get()) {
                String frame = unwrapSessionFrame(in.readUTF());
                Message message = SecureFrameCodec.decode(frame, password);
                if (message.type() == MessageType.TEXT || message.type() == MessageType.ACK) {
                    listener.onMessage(message);
                } else if (message.type() == MessageType.ERROR) {
                    synchronized (fileReceiver) {
                        if (fileReceiver.isActive()) {
                            fileReceiver.abort();
                        }
                    }
                    listener.onMessage(message);
                } else {
                    receiveFile(message);
                }
            }
        } catch (EOFException | SocketException e) {
            disconnect("Sunucu bağlantıyı kapattı.");
        } catch (IOException e) {
            disconnect("Mesaj alınamadı: " + e.getMessage());
        } finally {
            disconnect("Bağlantı kapatıldı.");
        }
    }

    private void receiveFile(Message message) throws IOException {
        synchronized (fileReceiver) {
            switch (message.type()) {
                case FILE_START -> fileReceiver.start((FileTransfer.Start) message.payload());
                case FILE_CHUNK -> fileReceiver.append((FileTransfer.Chunk) message.payload());
                case FILE_END -> {
                    listener.onFileReceived(fileReceiver.finish((FileTransfer.End) message.payload()));
                    return;
                }
                default -> throw new IOException("Beklenmeyen dosya paketi.");
            }
            listener.onFileProgress(fileReceiver.metadata(), fileReceiver.receivedBytes());
        }
    }

    private void disconnect(String reason) {
        if (closed.compareAndSet(false, true)) {
            closeSocket(socket);
            try {
                fileReceiver.close();
            } catch (IOException e) {
                reason += " Geçici PDF temizlenemedi: " + e.getMessage();
            }
            listener.onDisconnected(reason);
        }
    }

    private static void closeSocket(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) { }
    }

    @Override
    public void close() {
        disconnect("Bağlantı kesildi.");
    }
}
