package client2;

import common.crypto.ConnectionMode;
import common.crypto.KeyExchangeMethod;
import common.crypto.SessionHandshake;
import common.metrics.CountingStreams;
import common.metrics.HandshakeMetrics;
import common.metrics.MeasurementCsv;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Path;
import java.util.UUID;

/** Gerçek sunucuya bağlanarak dört algoritmanın el sıkışma ölçümlerini toplar. */
public final class KeyExchangeMeasurement {
    private KeyExchangeMeasurement() { }

    public static void main(String[] args) throws Exception {
        if (args.length > 6) {
            throw new IllegalArgumentException("Kullanım: host port csv ısınma_sayısı ölçüm_sayısı ağ_koşulları");
        }
        String host = args.length > 0 ? args[0] : "127.0.0.1";
        int port = args.length > 1 ? Integer.parseInt(args[1]) : 5000;
        Path output = Path.of(args.length > 2 ? args[2] : "docs/measurements/client.csv");
        int warmups = args.length > 3 ? Integer.parseInt(args[3]) : 3;
        int repetitions = args.length > 4 ? Integer.parseInt(args[4]) : 1;
        String conditions = args.length > 5 ? args[5] : "unspecified";
        if (host.isBlank() || port < 1 || port > 65535 || warmups < 0 || repetitions < 1) {
            throw new IllegalArgumentException("Adres/port, ısınma (>=0) ve ölçüm sayısını (>=1) kontrol edin.");
        }
        conditions += " | target=" + host + ":" + port + " | warmups=" + warmups
                + " | repetitions=" + repetitions;
        Path warmupOutput = output.resolveSibling(output.getFileName() + ".warmup.csv");
        String room = "Olcum-" + UUID.randomUUID().toString().substring(0, 12);

        // Her algoritma kendi ısınmasını yapar; ısınma satırları ayrı dosyaya gider.
        for (KeyExchangeMethod method : KeyExchangeMethod.values()) {
            ConnectionMode mode = ConnectionMode.fromKeyExchange(method);
            for (int index = 0; index < warmups + repetitions; index++) {
                boolean warmup = index < warmups;
                try (Socket socket = new Socket()) {
                    socket.connect(new InetSocketAddress(host, port), 5000);
                    socket.setSoTimeout(15000);
                    CountingStreams streams = new CountingStreams(socket);
                    MeasurementCsv.Sample sample;
                    // TCP bağlantısı ve ObjectStream başlıkları süreye dahil değildir.
                    try (HandshakeMetrics metrics = HandshakeMetrics.begin()) {
                        byte[] key = SessionHandshake.connect(streams.input(), streams.output(), "Client2", mode, room);
                        metrics.finish();
                        java.util.Arrays.fill(key, (byte) 0);
                        sample = MeasurementCsv.capture("client", warmup ? "WARMUP" : "MEASURED",
                                mode, room, socket, streams, metrics);
                    }
                    // Dosya yazımı zaman aralığı bittikten sonra yapılır.
                    MeasurementCsv.append(warmup ? warmupOutput : output, sample, conditions);
                    System.out.println((warmup ? "WARMUP: " : "MEASURED: ") + method
                            + " | " + sample.networkBytes() + " byte | " + sample.connectionId());
                }
            }
        }
        System.out.println("CSV: " + output.toAbsolutePath());
        System.out.println("Isınma CSV: " + warmupOutput.toAbsolutePath());
    }
}
