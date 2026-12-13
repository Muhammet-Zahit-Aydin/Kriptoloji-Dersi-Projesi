package tests;

import client2.Client2Connection;
import common.FileTransfer;
import common.FileTransferReceiver;
import common.FileTransferSender;
import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import common.crypto.AesSessionFrameCodec;
import common.crypto.ConnectionMode;
import common.crypto.CryptoMode;
import common.crypto.MlKemUtils;
import common.crypto.SessionHandshake;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.crypto.KEM;
import server.Server;

/**
 * Güvensiz Mod + 4 güvenli anahtar değişimi (DH-2048, RSA-2048, ECDH-P256, ML-KEM-768)
 * için iki yönlü metin ve PDF aktarım matrisi doğrulaması.
 */
public final class TransferMatrixIntegrationTest {
    private record MatrixRow(
            ConnectionMode mode,
            String sessionStatus,
            boolean c1ToC2Text,
            boolean c2ToC1Text,
            boolean c1ToC2Pdf,
            boolean c2ToC1Pdf) { }

    private TransferMatrixIntegrationTest() { }

    public static void main(String[] args) throws Exception {
        Path tempDir = Files.createTempDirectory("kriptoloji-transfer-matrix-");
        System.setProperty("kriptoloji.server.files", tempDir.resolve("server").toString());

        Path pdf1To2 = tempDir.resolve("c1-to-c2.pdf");
        Path pdf2To1 = tempDir.resolve("c2-to-c1.pdf");
        Files.write(pdf1To2, samplePdf("Client1 -> Client2 matris PDF icerigi"));
        Files.write(pdf2To1, samplePdf("Client2 -> Client1 matris PDF icerigi"));

        List<MatrixRow> rows = new ArrayList<>();
        try (ServerSocket serverSocket = new ServerSocket(0)) {
            int port = serverSocket.getLocalPort();
            Thread.startVirtualThread(() -> {
                try {
                    Server.serve(serverSocket);
                } catch (IOException ignored) { }
            });

            for (ConnectionMode mode : ConnectionMode.values()) {
                rows.add(runModeScenario(port, mode, pdf1To2, pdf2To1, tempDir));
            }
            verifyTamperedMlKemCapsuleRejected(port);
        } finally {
            try (var paths = Files.walk(tempDir)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }

        printMatrix(rows);
        System.out.println("PASS: Güvensiz Mod + 4 güvenli yöntem için iki yönlü metin/PDF aktarım matrisi doğrulandı.");
        System.out.println("PASS: Değiştirilmiş ML-KEM-768 kapsülü sunucu tarafından HANDSHAKE_FAILED ile reddedildi.");
    }

    private static MatrixRow runModeScenario(int port, ConnectionMode mode,
            Path pdf1To2, Path pdf2To1, Path tempDir) throws Exception {
        BlockingQueue<String> c2Texts = new LinkedBlockingQueue<>();
        BlockingQueue<FileTransferReceiver.ReceivedFile> c2Files = new LinkedBlockingQueue<>();
        Client2Connection.Listener listener = new Client2Connection.Listener() {
            @Override
            public void onMessage(Message message) {
                if (message.type() == MessageType.TEXT) {
                    c2Texts.add((String) message.payload());
                }
            }

            @Override
            public void onFileReceived(FileTransferReceiver.ReceivedFile file) {
                c2Files.add(file);
            }

            @Override
            public void onDisconnected(String reason) { }
        };

        try (Socket c1Socket = new Socket("127.0.0.1", port);
             ObjectOutputStream c1Out = new ObjectOutputStream(c1Socket.getOutputStream());
             Client2Connection c2 = Client2Connection.connect(
                     "127.0.0.1", port, listener, CryptoMode.INSECURE, null, mode)) {
            c1Out.flush();
            ObjectInputStream c1In = new ObjectInputStream(c1Socket.getInputStream());
            byte[] c1SessionKey = SessionHandshake.connect(c1In, c1Out, "Client1", mode);
            c2.startReceiving();

            // Oturum durumunu her iki uçta doğrula.
            if (mode.isSecure()) {
                check(c1SessionKey != null && c1SessionKey.length == 16, mode + ": Client1 16 byte AES anahtarı üretmedi");
                check(c2.isSessionEncrypted() && c2.connectionMode() == mode, mode + ": Client2 şifreli oturum kurmadı");
            } else {
                check(c1SessionKey == null, "Güvensiz Mod'da Client1 oturum anahtarı null olmalı");
                check(!c2.isSessionEncrypted() && c2.connectionMode() == ConnectionMode.INSECURE,
                        "Güvensiz Mod'da Client2 şifresiz oturum açmalı");
            }

            BlockingQueue<String> c1Frames = new LinkedBlockingQueue<>();
            Thread.startVirtualThread(() -> {
                try {
                    while (!c1Socket.isClosed()) {
                        String wireFrame = c1In.readUTF();
                        boolean encryptedWire = AesSessionFrameCodec.isSessionFrame(wireFrame);
                        if (mode.isSecure() && !encryptedWire) {
                            throw new IOException(mode + " oturumunda şifresiz çerçeve geldi.");
                        }
                        if (!mode.isSecure() && encryptedWire) {
                            throw new IOException("Güvensiz Mod'da beklenmeyen AES oturum zarfı geldi.");
                        }
                        String appFrame = c1SessionKey == null
                                ? wireFrame
                                : AesSessionFrameCodec.decode(wireFrame, c1SessionKey);
                        c1Frames.add(appFrame);
                    }
                } catch (IOException expectedOnClose) { }
            });

            // Sunucuda iki oturumun da yönlendirmeye hazır olduğunu doğrula.
            synchronizePeers(c2, c1Frames);

            // 1) Client1 -> Client2 metin
            String text1To2 = "C1->C2 [" + mode.name() + "] Türkçe doğrulama: çğıöşü ÇĞIÖŞÜ";
            writeClient1Frame(c1Out, c1SessionKey, SecureFrameCodec.encode(
                    new Message(MessageType.TEXT, "Client1", "Client2", text1To2, null)));
            check(text1To2.equals(take(c2Texts)), mode + " C1->C2 metin uyuşmadı");

            // 2) Client2 -> Client1 metin
            String text2To1 = "C2->C1 [" + mode.name() + "] Türkçe doğrulama: ığüşöç İĞÜŞÖÇ";
            c2.sendText(text2To1);
            Message receivedText = takeNextNonSyncMessage(c1Frames);
            check(receivedText.type() == MessageType.TEXT && text2To1.equals(receivedText.payload()),
                    mode + " C2->C1 metin uyuşmadı");

            // 3) Client1 -> Client2 PDF
            FileTransfer.Start meta1 = FileTransferSender.inspect(pdf1To2);
            FileTransferSender.send(pdf1To2, meta1, "Client1", "Client2", packet ->
                    writeClient1Frame(c1Out, c1SessionKey, SecureFrameCodec.encode(packet)), bytes -> { });
            try (FileTransferReceiver.ReceivedFile received = take(c2Files)) {
                verifyPdfCopy(pdf1To2, received, tempDir, mode.name() + "-c1-to-c2.pdf");
            }

            // 4) Client2 -> Client1 PDF
            c2.sendPdf(pdf2To1, (m, b) -> { });
            try (FileTransferReceiver receiver = new FileTransferReceiver()) {
                FileTransferReceiver.ReceivedFile completed = null;
                while (completed == null) {
                    Message packet = SecureFrameCodec.decode(take(c1Frames));
                    switch (packet.type()) {
                        case FILE_START -> receiver.start((FileTransfer.Start) packet.payload());
                        case FILE_CHUNK -> receiver.append((FileTransfer.Chunk) packet.payload());
                        case FILE_END -> completed = receiver.finish((FileTransfer.End) packet.payload());
                        // Önceki Client-1 -> Client-2 aktarımının ACK'si aynı okuma kuyruğuna gelir.
                        case ACK -> { }
                        default -> throw new AssertionError(mode + " beklenmeyen PDF paketi: " + packet.type());
                    }
                }
                try (FileTransferReceiver.ReceivedFile received = completed) {
                    verifyPdfCopy(pdf2To1, received, tempDir, mode.name() + "-c2-to-c1.pdf");
                }
            }

            String sessionStatus = mode.isSecure() ? "Aktif | Şifreli (AES-128-GCM)" : "Aktif | Şifresiz (Güvensiz)";
            return new MatrixRow(mode, sessionStatus, true, true, true, true);
        }
    }

    /** 1 bit değiştirilmiş 1088 byte ML-KEM kapsülünün sunucu tarafından reddedildiğini doğrular. */
    private static void verifyTamperedMlKemCapsuleRejected(int port) throws Exception {
        try (Socket socket = new Socket("127.0.0.1", port);
             ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream())) {
            socket.setSoTimeout(5000);
            out.flush();
            ObjectInputStream in = new ObjectInputStream(socket.getInputStream());

            out.writeUTF(SecureFrameCodec.encode(new Message(
                    MessageType.KEY_EXCHANGE_INIT, "Client1", "Server",
                    ConnectionMode.ML_KEM_768.wireBytes(), null)));
            out.flush();

            Message pubKeyMsg = SecureFrameCodec.decode(in.readUTF());
            check(pubKeyMsg.type() == MessageType.ML_KEM_PUB_KEY_EXCHANGE, "ML-KEM açık anahtarı gelmedi");
            PublicKey serverPub = MlKemUtils.getPublicKeyFromBytes((byte[]) pubKeyMsg.payload());
            KEM.Encapsulated encapsulated = MlKemUtils.encapsulate(serverPub);

            byte[] tamperedCapsule = encapsulated.encapsulation().clone();
            tamperedCapsule[0] ^= 0x01;
            byte[] clientKey = MlKemUtils.deriveAes128Key(encapsulated.key().getEncoded()).getEncoded();

            out.writeUTF(SecureFrameCodec.encode(new Message(
                    MessageType.ML_KEM_CAPSULE_EXCHANGE, "Client1", "Server", tamperedCapsule, null)));
            out.writeUTF(AesSessionFrameCodec.encode("ML-KEM-768-CONFIRM:Client1", clientKey));
            out.flush();

            Message ack = SecureFrameCodec.decode(in.readUTF());
            check(ack.type() == MessageType.HANDSHAKE_FAILED,
                    "Değiştirilmiş ML-KEM kapsülü reddedilmedi, gelen yanıt: " + ack.type());
        }
    }

    private static void synchronizePeers(Client2Connection c2, BlockingQueue<String> c1Frames) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            c2.sendText("SYNC");
            String frame = c1Frames.poll(100, TimeUnit.MILLISECONDS);
            if (frame != null && "SYNC".equals(SecureFrameCodec.decode(frame).payload())) {
                return;
            }
        }
        throw new AssertionError("İki istemci arasında yönlendirme hazır olmadı.");
    }

    private static Message takeNextNonSyncMessage(BlockingQueue<String> frames) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            String frame = frames.poll(150, TimeUnit.MILLISECONDS);
            if (frame == null) continue;
            Message message = SecureFrameCodec.decode(frame);
            if (message.type() == MessageType.TEXT && "SYNC".equals(message.payload())) continue;
            return message;
        }
        throw new AssertionError("Beklenen metin mesajı zamanında gelmedi.");
    }

    private static void writeClient1Frame(ObjectOutputStream out, byte[] sessionKey, String applicationFrame)
            throws IOException {
        String wireFrame = sessionKey == null
                ? applicationFrame
                : AesSessionFrameCodec.encode(applicationFrame, sessionKey);
        out.writeUTF(wireFrame);
        out.flush();
    }

    private static void verifyPdfCopy(Path source, FileTransferReceiver.ReceivedFile received,
            Path tempDir, String outputName) throws Exception {
        Path saved = tempDir.resolve(outputName);
        received.saveTo(saved);
        Path serverCopy = tempDir.resolve("server").resolve(received.metadata().fileId() + ".pdf");
        String expectedHash = sha256(source);
        for (Path copy : new Path[] {saved, serverCopy}) {
            check(Files.exists(copy), "PDF kopyası bulunamadı: " + copy);
            check(Files.size(copy) == Files.size(source) && Files.mismatch(source, copy) == -1
                            && sha256(copy).equals(expectedHash),
                    outputName + ": PDF boyutu, içeriği veya SHA-256 özeti uyuşmadı");
        }
    }

    private static String sha256(Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (var input = Files.newInputStream(path)) {
            byte[] buffer = new byte[8192];
            int n;
            while ((n = input.read(buffer)) != -1) {
                digest.update(buffer, 0, n);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static byte[] samplePdf(String label) {
        String content = "BT /F1 12 Tf 50 750 Td (" + label + ") Tj ET\n" + "% matrix-padding\n".repeat(4500);
        String[] objects = {
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                "<< /Length " + content.length() + " >>\nstream\n" + content + "endstream"
        };
        StringBuilder pdf = new StringBuilder("%PDF-1.4\n");
        StringBuilder xref = new StringBuilder("xref\n0 6\n0000000000 65535 f \n");
        for (int i = 0; i < objects.length; i++) {
            xref.append(String.format(Locale.ROOT, "%010d 00000 n \n", pdf.length()));
            pdf.append(i + 1).append(" 0 obj\n").append(objects[i]).append("\nendobj\n");
        }
        int offset = pdf.length();
        return pdf.append(xref).append("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n")
                .append(offset).append("\n%%EOF\n").toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static <T> T take(BlockingQueue<T> queue) throws InterruptedException {
        T value = queue.poll(8, TimeUnit.SECONDS);
        if (value == null) {
            throw new AssertionError("Beklenen ağ olayı zaman aşımına uğradı.");
        }
        return value;
    }

    private static void printMatrix(List<MatrixRow> rows) {
        String line = "+-------------------------+-------------------------------+---------+---------+---------+---------+";
        System.out.println(line);
        System.out.printf("| %-23s | %-29s | %-7s | %-7s | %-7s | %-7s |%n",
                "Seçilen Yöntem", "Oturum Durumu", "C1->C2T", "C2->C1T", "C1->C2P", "C2->C1P");
        System.out.println(line);
        for (MatrixRow row : rows) {
            System.out.printf("| %-23s | %-29s | %-7s | %-7s | %-7s | %-7s |%n",
                    row.mode().toString(),
                    row.sessionStatus(),
                    row.c1ToC2Text() ? "PASS" : "FAIL",
                    row.c2ToC1Text() ? "PASS" : "FAIL",
                    row.c1ToC2Pdf() ? "PASS" : "FAIL",
                    row.c2ToC1Pdf() ? "PASS" : "FAIL");
        }
        System.out.println(line);
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
