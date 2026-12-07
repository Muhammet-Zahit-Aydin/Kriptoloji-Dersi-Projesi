package tests;

import client2.KeyExchangeMeasurement;
import common.Message;
import common.MessageType;
import common.SecureFrameCodec;
import common.crypto.KeyExchangeMethod;
import common.crypto.KeyExchangeRegistry;
import common.metrics.MeasurementCsv;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import server.Server;

/** Gerçek el sıkışmada iki uçtaki sayaçları ve CSV/ısınma ayrımını doğrular. */
public final class KeyExchangeMeasurementTest {
    private KeyExchangeMeasurementTest() { }

    public static void main(String[] args) throws Exception {
        Path directory = Files.createTempDirectory("key-exchange-metrics-");
        Path serverCsv = directory.resolve("server.csv");
        Path clientCsv = directory.resolve("client.csv");
        System.setProperty(MeasurementCsv.SERVER_PATH_PROPERTY, serverCsv.toString());
        System.setProperty(MeasurementCsv.CONDITIONS_PROPERTY, "local test server");
        try (ServerSocket listener = new ServerSocket(0)) {
            Thread.startVirtualThread(() -> {
                try { Server.serve(listener); } catch (IOException expectedOnClose) { }
            });
            KeyExchangeMeasurement.main(new String[] {"127.0.0.1", "" + listener.getLocalPort(),
                    clientCsv.toString(), "1", "1", "loopback, \"test\""});
            List<List<String>> measured = rows(clientCsv);
            List<List<String>> warmups = rows(directory.resolve("client.csv.warmup.csv"));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (rows(serverCsv).size() < 8 && System.nanoTime() < deadline) Thread.sleep(10);
            Map<String, List<String>> serverRows = rows(serverCsv).stream()
                    .collect(Collectors.toMap(row -> row.get(4), row -> row));
            check(measured.size() == 4 && warmups.size() == 4 && serverRows.size() == 8,
                    "Isınma ve ölçüm satırları ayrılmadı");
            for (List<String> row : measured) check("MEASURED".equals(row.get(2)), "Ölçümde ısınma var");
            for (List<String> row : warmups) check("WARMUP".equals(row.get(2)), "Isınma etiketi yok");
            List<List<String>> allClientRows = new ArrayList<>(measured);
            allClientRows.addAll(warmups);
            for (List<String> client : allClientRows) {
                List<String> server = serverRows.get(client.get(4));
                check(server != null && client.get(3).equals(server.get(3)), "İki uç aynı bağlantıyla eşleşmedi");
                check(client.get(8).equals(server.get(9)) && client.get(9).equals(server.get(8)),
                        "Gönderilen/alınan byte sayıları iki uçta uyuşmuyor");
                check(Long.parseLong(client.get(10)) == Long.parseLong(client.get(8)) + Long.parseLong(client.get(9)),
                        "Toplam ağ byte hesabı hatalı");
                for (List<String> sample : List.of(client, server)) {
                    check(Double.parseDouble(sample.get(7)) >= Double.parseDouble(sample.get(6)),
                            "Anahtar üretimi toplam el sıkışmadan uzun");
                    check(!sample.get(11).isBlank() && !sample.get(12).isBlank() && !sample.get(15).isBlank(),
                            "Sürüm/donanım/sağlayıcı bilgisi eksik");
                }
                boolean clientGeneratesPair = client.get(3).startsWith("DH-") || client.get(3).startsWith("ECDH-");
                check((Double.parseDouble(client.get(6)) > 0) == clientGeneratesPair,
                        "İstemci asimetrik anahtar üretim tarafı yanlış");
                check(Double.parseDouble(server.get(6)) > 0, "Sunucu anahtar üretimi ölçülmedi");
                check(client.get(16).startsWith("loopback, \"test\""), "CSV virgül/tırnak kaçışı bozuk");
            }
            failedHandshakeProducesNoSample(directory.resolve("failed.csv"));
        } finally {
            System.clearProperty(MeasurementCsv.SERVER_PATH_PROPERTY);
            System.clearProperty(MeasurementCsv.CONDITIONS_PROPERTY);
            try (var paths = Files.walk(directory)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
        System.out.println("PASS: Four algorithms, separate client/server timings and matching byte counters.");
        System.out.println("PASS: Warmups isolated from measured CSV; environment and CSV escaping verified.");
        System.out.println("PASS: Failed handshake does not produce a successful measurement row.");
    }

    private static void failedHandshakeProducesNoSample(Path output) throws Exception {
        CompletableFuture<Void> finished = new CompletableFuture<>();
        try (ServerSocket listener = new ServerSocket(0)) {
            Thread.startVirtualThread(() -> {
                try (var socket = listener.accept()) {
                    socket.setSoTimeout(5000);
                    ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream());
                    out.flush();
                    ObjectInputStream in = new ObjectInputStream(socket.getInputStream());
                    Message selection = SecureFrameCodec.decode(in.readUTF());
                    KeyExchangeRegistry.get(KeyExchangeMethod.DH_2048)
                            .performServerHandshake(in, out, selection.senderId());
                    out.writeUTF(SecureFrameCodec.encode(new Message(MessageType.HANDSHAKE_FAILED, new byte[0])));
                    out.flush();
                    finished.complete(null);
                } catch (Exception e) { finished.completeExceptionally(e); }
            });
            try {
                KeyExchangeMeasurement.main(new String[] {"127.0.0.1", "" + listener.getLocalPort(),
                        output.toString(), "0", "1"});
                throw new AssertionError("Başarısız ACK ölçüm olarak kabul edildi");
            } catch (IOException expected) { }
            finished.get(5, TimeUnit.SECONDS);
            check(!Files.exists(output), "Başarısız el sıkışma CSV'ye yazıldı");
        }
    }

    private static List<List<String>> rows(Path path) throws IOException {
        if (!Files.exists(path)) return List.of();
        List<String> lines = Files.readAllLines(path);
        check(!lines.isEmpty() && MeasurementCsv.HEADER.equals(lines.getFirst()), "CSV başlığı farklı");
        return lines.stream().skip(1).map(KeyExchangeMeasurementTest::parseRow).toList();
    }

    private static List<String> parseRow(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder value = new StringBuilder();
        boolean quoted = false;
        for (int index = 0; index < line.length(); index++) {
            char character = line.charAt(index);
            if (character == '"') {
                if (quoted && index + 1 < line.length() && line.charAt(index + 1) == '"') {
                    value.append('"');
                    index++;
                } else quoted = !quoted;
            } else if (character == ',' && !quoted) {
                fields.add(value.toString());
                value.setLength(0);
            } else value.append(character);
        }
        fields.add(value.toString());
        check(!quoted && fields.size() == 17, "CSV satırı ayrıştırılamadı");
        return fields;
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
