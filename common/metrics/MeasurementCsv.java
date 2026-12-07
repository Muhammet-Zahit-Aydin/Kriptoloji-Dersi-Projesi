package common.metrics;

import common.crypto.ConnectionMode;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.Security;
import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

/** Başarılı el sıkışma ölçümlerini UTF-8 CSV'ye, ortam bilgileriyle birlikte ekler. */
public final class MeasurementCsv {
    public static final String SERVER_PATH_PROPERTY = "kriptoloji.metrics.serverCsv";
    public static final String CONDITIONS_PROPERTY = "kriptoloji.metrics.conditions";
    public static final String HEADER = "timestamp,side,phase,method,connection_id,room,keygen_ms,exchange_ms,"
            + "sent_bytes,received_bytes,network_bytes,java_version,os,cpu,logical_processors,providers,conditions";

    private MeasurementCsv() { }

    public record Sample(String side, String phase, ConnectionMode mode, String connectionId, String room,
            long keyGenerationNanos, long exchangeNanos, long sentBytes, long receivedBytes) {
        public long networkBytes() { return sentBytes + receivedBytes; }
    }

    public static Sample capture(String side, String phase, ConnectionMode mode, String room,
            Socket socket, CountingStreams streams, HandshakeMetrics metrics) {
        // İki dosyada da istemcinin IP:port değeri aynı bağlantıyı tanımlar.
        InetSocketAddress client = (InetSocketAddress) ("client".equals(side)
                ? socket.getLocalSocketAddress() : socket.getRemoteSocketAddress());
        String connectionId = client.getAddress().getHostAddress() + ":" + client.getPort();
        return new Sample(side, phase, mode, connectionId, room, metrics.keyGenerationNanos(),
                metrics.exchangeNanos(), streams.sentBytes(), streams.receivedBytes());
    }

    /** Aynı sunucu sürecindeki eşzamanlı bağlantılar CSV satırlarını bölemez. */
    public static synchronized void append(Path path, Sample sample, String conditions) throws IOException {
        Path destination = path.toAbsolutePath();
        Files.createDirectories(destination.getParent());
        boolean empty = !Files.exists(destination) || Files.size(destination) == 0;
        if (!empty) {
            try (var reader = Files.newBufferedReader(destination, StandardCharsets.UTF_8)) {
                if (!HEADER.equals(reader.readLine())) throw new IOException("CSV başlığı uyuşmuyor: " + path);
            }
        }
        String providers = Arrays.stream(Security.getProviders())
                .map(provider -> provider.getName() + ":" + provider.getVersionStr())
                .collect(Collectors.joining(" | "));
        String cpu = System.getenv("PROCESSOR_IDENTIFIER");
        String method = sample.mode().isSecure() ? sample.mode().keyExchangeMethod().toString() : "INSECURE";
        Object[] values = {Instant.now(), sample.side(), sample.phase(), method, sample.connectionId(), sample.room(),
                milliseconds(sample.keyGenerationNanos()), milliseconds(sample.exchangeNanos()),
                sample.sentBytes(), sample.receivedBytes(), sample.networkBytes(), Runtime.version(),
                System.getProperty("os.name") + " " + System.getProperty("os.version") + " " + System.getProperty("os.arch"),
                cpu == null ? "unspecified" : cpu, Runtime.getRuntime().availableProcessors(), providers, conditions};
        String row = Arrays.stream(values).map(MeasurementCsv::escape).collect(Collectors.joining(","));
        Files.writeString(destination, (empty ? HEADER + "\n" : "") + row + "\n", StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    private static String milliseconds(long nanos) {
        return String.format(Locale.ROOT, "%.6f", nanos / 1_000_000.0);
    }

    private static String escape(Object value) {
        return "\"" + String.valueOf(value).replace("\"", "\"\"") + "\"";
    }
}
