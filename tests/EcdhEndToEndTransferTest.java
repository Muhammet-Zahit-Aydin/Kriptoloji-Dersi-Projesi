package tests;

import client2.Client2Connection;
import common.FileTransfer;
import common.FileTransferReceiver;
import common.FileTransferSender;
import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import common.crypto.AesSessionFrameCodec;
import common.crypto.CryptoMode;
import common.crypto.KeyExchangeMethod;
import common.crypto.SessionHandshake;
import server.Server;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

public final class EcdhEndToEndTransferTest {
    public static void main(String[] args) throws Exception {
        Path tempDir = Files.createTempDirectory("ecdh-e2e-test");
        Path pdf1To2 = tempDir.resolve("c1-to-c2.pdf");
        Path pdf2To1 = tempDir.resolve("c2-to-c1.pdf");
        byte[] pdfBytes1 = samplePdf("Client1 -> Client2 ECDH PDF icerigi");
        byte[] pdfBytes2 = samplePdf("Client2 -> Client1 ECDH PDF icerigi");
        Files.write(pdf1To2, pdfBytes1);
        Files.write(pdf2To1, pdfBytes2);

        try (ServerSocket serverSocket = new ServerSocket(0)) {
            int port = serverSocket.getLocalPort();
            Thread.startVirtualThread(() -> {
                try {
                    Server.serve(serverSocket);
                } catch (IOException ignored) { }
            });

            CompletableFuture<String> c2ReceivedText = new CompletableFuture<>();
            CompletableFuture<byte[]> c2ReceivedPdf = new CompletableFuture<>();

            Client2Connection.Listener listener = new Client2Connection.Listener() {
                @Override
                public void onMessage(Message message) {
                    if (message.type() == MessageType.TEXT) {
                        c2ReceivedText.complete((String) message.payload());
                    }
                }

                @Override
                public void onFileReceived(FileTransferReceiver.ReceivedFile file) {
                    try (file) {
                        Path saved = tempDir.resolve("received-by-c2.pdf");
                        file.saveTo(saved);
                        c2ReceivedPdf.complete(Files.readAllBytes(saved));
                    } catch (IOException e) {
                        c2ReceivedPdf.completeExceptionally(e);
                    }
                }

                @Override
                public void onDisconnected(String reason) { }
            };

            // Client-1 bağlantısı (ECDH-P256)
            try (Socket c1Socket = new Socket("127.0.0.1", port);
                 ObjectOutputStream c1Out = new ObjectOutputStream(c1Socket.getOutputStream());
                 Client2Connection c2 = Client2Connection.connect(
                         "127.0.0.1", port, listener, CryptoMode.INSECURE, null, KeyExchangeMethod.ECDH_P256)) {

                c1Out.flush();
                ObjectInputStream c1In = new ObjectInputStream(c1Socket.getInputStream());
                byte[] c1SessionKey = SessionHandshake.connect(c1In, c1Out, "Client1", KeyExchangeMethod.ECDH_P256);
                c2.startReceiving();

                // 1) Client1 -> Client2 metin
                String text1 = "Merhaba Client2! ECDH-P256 testi: çğıöşü";
                String appFrame1 = SecureFrameCodec.encode(
                        new Message(MessageType.TEXT, "Client1", "Client2", text1, null),
                        CryptoMode.INSECURE, null);
                c1Out.writeUTF(AesSessionFrameCodec.encode(appFrame1, c1SessionKey));
                c1Out.flush();
                assertEqual(text1, c2ReceivedText.get(5, TimeUnit.SECONDS), "Client1 -> Client2 metin");

                // 2) Client2 -> Client1 metin
                String text2 = "Merhaba Client1! İki yönlü ECDH doğrulandı.";
                c2.sendText(text2);
                String decodedFromC2 = AesSessionFrameCodec.decode(c1In.readUTF(), c1SessionKey);
                Message c1Msg = SecureFrameCodec.decode(decodedFromC2, null);
                assertEqual(text2, (String) c1Msg.payload(), "Client2 -> Client1 metin");

                // 3) Client1 -> Client2 PDF
                FileTransfer.Start meta1 = FileTransferSender.inspect(pdf1To2);
                FileTransferSender.send(pdf1To2, meta1, "Client1", "Client2", packet -> {
                    String frame = AesSessionFrameCodec.encode(SecureFrameCodec.encode(packet), c1SessionKey);
                    c1Out.writeUTF(frame);
                    c1Out.flush();
                }, bytes -> { });
                assertBytesEqual(pdfBytes1, c2ReceivedPdf.get(5, TimeUnit.SECONDS), "Client1 -> Client2 PDF");

                // İlk PDF'nin sunucu onayı, ters yöndeki dosya paketlerinden önce okunur.
                Message pdfAck = SecureFrameCodec.decode(AesSessionFrameCodec.decode(c1In.readUTF(), c1SessionKey), null);
                if (pdfAck.type() != MessageType.ACK) {
                    throw new AssertionError("İlk PDF için ACK bekleniyordu: " + pdfAck.type());
                }

                // 4) Client2 -> Client1 PDF
                c2.sendPdf(pdf2To1, (m, b) -> { });
                byte[] c1ReceivedPdfBytes;
                try (FileTransferReceiver receiver = new FileTransferReceiver()) {
                    FileTransferReceiver.ReceivedFile received = null;
                    while (received == null) {
                        String frame = AesSessionFrameCodec.decode(c1In.readUTF(), c1SessionKey);
                        Message packet = SecureFrameCodec.decode(frame, null);
                        switch (packet.type()) {
                            case FILE_START -> receiver.start((FileTransfer.Start) packet.payload());
                            case FILE_CHUNK -> receiver.append((FileTransfer.Chunk) packet.payload());
                            case FILE_END -> received = receiver.finish((FileTransfer.End) packet.payload());
                            default -> throw new AssertionError("Beklenmeyen paket: " + packet.type());
                        }
                    }
                    try (FileTransferReceiver.ReceivedFile completed = received) {
                        Path saved = tempDir.resolve("received-by-c1.pdf");
                        completed.saveTo(saved);
                        c1ReceivedPdfBytes = Files.readAllBytes(saved);
                    }
                }
                assertBytesEqual(pdfBytes2, c1ReceivedPdfBytes, "Client2 -> Client1 PDF");

                System.out.println("[BAŞARILI] ECDH-P256 iki yönlü metin ve PDF aktarımı doğrulandı.");
            }
        }
    }

    private static byte[] samplePdf(String body) {
        String content = "%PDF-1.4\n% " + body + "\n1 0 obj <<>> endobj\n%%EOF\n";
        return content.getBytes(StandardCharsets.US_ASCII);
    }

    private static void assertEqual(String expected, String actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + " uyuşmadı! Beklenen: " + expected + ", Gelen: " + actual);
        }
    }

    private static void assertBytesEqual(byte[] expected, byte[] actual, String label) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(label + " bayt içeriği uyuşmadı!");
        }
    }
}
