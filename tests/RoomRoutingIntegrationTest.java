package tests;

import client2.Client2Connection;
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
import common.crypto.SessionHandshake;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import server.Server;

/** Gerçek sunucuda oda ayrımı, grup yayını, PDF ve yeniden bağlantı kontrolleri. */
public final class RoomRoutingIntegrationTest {
    private static final String PASSWORD = "oda-testi-parolası";

    private static final class Events implements Client2Connection.Listener {
        final BlockingQueue<Message> messages = new LinkedBlockingQueue<>();
        final BlockingQueue<FileTransferReceiver.ReceivedFile> files = new LinkedBlockingQueue<>();
        public void onMessage(Message message) { messages.add(message); }
        public void onDisconnected(String reason) { }
        public void onFileReceived(FileTransferReceiver.ReceivedFile file) { files.add(file); }
    }

    /** Client-1'in kullandığı ortak protokolü GUI gerektirmeden çalıştırır. */
    private static final class Peer implements AutoCloseable {
        final Socket socket;
        final ObjectOutputStream out;
        final ObjectInputStream in;
        final byte[] key;
        final String clientId;

        Peer(int port, ConnectionMode mode, String room, String clientId) throws IOException {
            this.clientId = clientId;
            socket = new Socket("127.0.0.1", port);
            socket.setSoTimeout(5000);
            out = new ObjectOutputStream(socket.getOutputStream());
            out.flush();
            in = new ObjectInputStream(socket.getInputStream());
            key = SessionHandshake.connect(in, out, clientId, mode, room);
        }

        void write(Message message, CryptoMode mode) throws IOException {
            String frame = SecureFrameCodec.encode(message, mode, PASSWORD);
            out.writeUTF(key == null ? frame : AesSessionFrameCodec.encode(frame, key));
            out.flush();
        }

        Message read() throws IOException {
            String frame = in.readUTF();
            return SecureFrameCodec.decode(key == null ? frame : AesSessionFrameCodec.decode(frame, key), PASSWORD);
        }

        void expectSilence() throws IOException {
            socket.setSoTimeout(200);
            try {
                in.readUTF();
                throw new AssertionError("Başka odaya çerçeve sızdı veya göndericiye geri döndü");
            } catch (SocketTimeoutException expected) {
                // Bekleme süresince hiçbir uygulama çerçevesi gelmemelidir.
            } finally {
                socket.setSoTimeout(5000);
            }
        }

        public void close() throws IOException { socket.close(); }
    }

    public static void main(String[] args) throws Exception {
        Path directory = Files.createTempDirectory("room-routing-");
        System.setProperty("kriptoloji.server.files", directory.resolve("server").toString());
        Path source = directory.resolve("source.pdf");
        byte[] pdf = ("%PDF-1.4\n" + "Oda PDF testi\n".repeat(3000) + "%%EOF\n")
                .getBytes(StandardCharsets.UTF_8);
        Files.write(source, pdf);
        try (ServerSocket listener = new ServerSocket(0)) {
            Thread.startVirtualThread(() -> {
                try { Server.serve(listener); } catch (IOException expectedOnClose) { }
            });
            for (ConnectionMode mode : ConnectionMode.values()) {
                verifyRooms(listener.getLocalPort(), mode, source, pdf, directory);
            }
            verifyInvalidRoomAndLegacySelection(listener.getLocalPort());
        } finally {
            try (var paths = Files.walk(directory)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
        System.out.println("PASS: Five connection modes, room-only text/PDF and group broadcasts.");
        System.out.println("PASS: Protected text, room changes on reconnect and legacy default room.");
        System.out.println("PASS: Invalid room names rejected by client and server.");
    }

    private static void verifyRooms(int port, ConnectionMode mode, Path source, byte[] pdf,
            Path directory) throws Exception {
        Events events = new Events();
        try (Peer first = new Peer(port, mode, "Çalışma A", "Client1-A");
             Peer sameRole = new Peer(port, mode, "Çalışma A", "Client1-B");
             Peer outsider = new Peer(port, mode, "Çalışma B", "Client1-C");
             Client2Connection client = Client2Connection.connect("127.0.0.1", port, events,
                     CryptoMode.AES_128_GCM, PASSWORD, mode, " Çalışma A ")) {
            client.startReceiving();
            // Aynı odadaki farklı kimlikli üyeler grup yayınına katılır.
            for (CryptoMode textMode : CryptoMode.values()) {
                String text = mode.name() + " / " + textMode + " / Türkçe 👋";
                first.write(new Message(MessageType.TEXT, first.clientId, null, text, null), textMode);
                check(text.equals(take(events.messages).payload()), "Client-2 oda mesajını alamadı");
                check(text.equals(sameRole.read().payload()), "Aynı roldeki oda üyesi mesajı alamadı");
            }
            client.sendText("Odaya yanıt");
            check("Odaya yanıt".equals(first.read().payload()), "Client-1 yanıtı alamadı");
            check("Odaya yanıt".equals(sameRole.read().payload()), "Grup yanıtı dağıtılmadı");

            client.sendPdf(source, (metadata, bytes) -> { });
            readPdf(first, pdf, directory.resolve("first.pdf"));
            readPdf(sameRole, pdf, directory.resolve("same-role.pdf"));
            Message pdfAck = take(events.messages);
            check(pdfAck.type() == MessageType.ACK
                            && String.valueOf(pdfAck.payload()).startsWith("PDF aktarımı tamamlandı: "),
                    "Client-2 PDF tamamlanma ACK'si alınmadı");
            FileTransferSender.send(source, FileTransferSender.inspect(source), first.clientId, null,
                    message -> first.write(message, CryptoMode.INSECURE), bytes -> { });
            try (FileTransferReceiver.ReceivedFile received = take(events.files)) {
                Path copy = directory.resolve("client2.pdf");
                received.saveTo(copy);
                check(Arrays.equals(pdf, Files.readAllBytes(copy)), "Client-2 PDF içeriği farklı");
                Files.delete(copy);
            }
            readPdf(sameRole, pdf, directory.resolve("same-role.pdf"));
            Message peerAck = first.read();
            check(peerAck.type() == MessageType.ACK
                            && String.valueOf(peerAck.payload()).startsWith("PDF aktarımı tamamlandı: "),
                    "Client-1 PDF tamamlanma ACK'si alınmadı");
            outsider.expectSilence();

            // Hedef kimliği eşleşse bile farklı odadan gönderim engellenmelidir.
            outsider.write(new Message(MessageType.TEXT, outsider.clientId, "Client2", "Başka oda", null),
                    CryptoMode.AES_128_GCM);
            check(events.messages.poll(200, TimeUnit.MILLISECONDS) == null, "Hedef kimliğiyle oda sınırı aşıldı");
            client.close();
            Events reconnected = new Events();
            try (Client2Connection moved = Client2Connection.connect("127.0.0.1", port, reconnected,
                    CryptoMode.INSECURE, null, mode, "Çalışma B")) {
                moved.startReceiving();
                outsider.write(new Message(MessageType.TEXT, outsider.clientId, null, "Yeni oda", null), CryptoMode.INSECURE);
                check("Yeni oda".equals(take(reconnected.messages).payload()), "Yeniden bağlantıda oda değişmedi");
                first.expectSilence();
                sameRole.expectSilence();
            }
        }
    }

    private static void readPdf(Peer peer, byte[] expected, Path copy) throws Exception {
        try (FileTransferReceiver receiver = new FileTransferReceiver()) {
            receiver.start((FileTransfer.Start) peer.read().payload());
            while (true) {
                Message packet = peer.read();
                if (packet.type() == MessageType.FILE_END) {
                    try (FileTransferReceiver.ReceivedFile file = receiver.finish((FileTransfer.End) packet.payload())) {
                        file.saveTo(copy);
                        check(Arrays.equals(expected, Files.readAllBytes(copy)), "Oda PDF içeriği farklı");
                        Files.delete(copy);
                    }
                    return;
                }
                receiver.append((FileTransfer.Chunk) packet.payload());
            }
        }
    }

    private static void verifyInvalidRoomAndLegacySelection(int port) throws Exception {
        for (String room : new String[] {"", " ", "a\nb", "x".repeat(41)}) {
            try {
                ChatRoom.normalizeName(room);
                throw new AssertionError("Geçersiz oda adı yerelde kabul edildi");
            } catch (IllegalArgumentException expected) { }
        }
        Events events = new Events();
        try (Client2Connection client = Client2Connection.connect("127.0.0.1", port, events,
                     CryptoMode.INSECURE, null, ConnectionMode.INSECURE);
             Socket legacy = new Socket("127.0.0.1", port);
             ObjectOutputStream out = new ObjectOutputStream(legacy.getOutputStream())) {
            legacy.setSoTimeout(5000);
            out.flush();
            ObjectInputStream in = new ObjectInputStream(legacy.getInputStream());
            out.writeUTF(SecureFrameCodec.encode(new Message(MessageType.KEY_EXCHANGE_INIT,
                    "Client1", "Server", ConnectionMode.INSECURE.wireBytes(), null)));
            out.flush();
            check(SecureFrameCodec.decode(in.readUTF()).type() == MessageType.HANDSHAKE_SUCCESS,
                    "Eski seçim paketi varsayılan odaya katılamadı");
            client.startReceiving();
            out.writeUTF("Varsayılan oda");
            out.flush();
            check("Varsayılan oda".equals(take(events.messages).payload()), "Varsayılan oda eşleşmedi");
        }
        try (Socket socket = new Socket("127.0.0.1", port);
             ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream())) {
            socket.setSoTimeout(5000);
            out.flush();
            ObjectInputStream in = new ObjectInputStream(socket.getInputStream());
            out.writeUTF(SecureFrameCodec.encode(new Message(MessageType.KEY_EXCHANGE_INIT,
                    "Client1", "Server", ConnectionMode.INSECURE.wireBytes(), null, "a\nb")));
            out.flush();
            check(SecureFrameCodec.decode(in.readUTF()).type() == MessageType.HANDSHAKE_FAILED,
                    "Sunucu geçersiz oda adını kabul etti");
        }
    }

    private static <T> T take(BlockingQueue<T> queue) throws InterruptedException {
        T value = queue.poll(5, TimeUnit.SECONDS);
        if (value == null) throw new AssertionError("Beklenen oda verisi gelmedi");
        return value;
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
