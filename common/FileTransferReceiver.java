package common;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;

/** Eksik dosyayı geçici alanda tutar; yalnızca doğrulanmış END ile kayda hazırlar. */
public final class FileTransferReceiver implements AutoCloseable {
    public static final String INCOMPLETE_DIR_PROPERTY = "kriptoloji.server.incomplete.dir";

    private FileTransfer.Start start;
    private Path temporary;
    private OutputStream output;
    private long received;
    private int sequence;

    public synchronized boolean isActive() {
        return start != null;
    }

    public synchronized void start(FileTransfer.Start metadata) throws IOException {
        if (start != null) {
            throw new IOException("Önceki PDF aktarımı tamamlanmadan yeni aktarım başlatılamaz.");
        }
        Path path = Files.createTempFile("kriptoloji-pdf-", ".part");
        try {
            output = Files.newOutputStream(path);
            temporary = path;
            start = metadata;
            received = 0;
            sequence = 0;
        } catch (IOException e) {
            Files.deleteIfExists(path);
            throw e;
        }
    }

    public synchronized void append(FileTransfer.Chunk chunk) throws IOException {
        if (start == null) {
            throw new IOException("FILE_START alınmadan PDF parçası gönderildi.");
        }
        if (!start.fileId().equals(chunk.fileId())) {
            throw new IOException("PDF dosya kimliği aktif aktarımla uyuşmuyor.");
        }
        if (chunk.sequence() < sequence) {
            throw new IOException("Yinelenen PDF parçası alındı (beklenen: " + sequence
                    + ", gelen: " + chunk.sequence() + ").");
        }
        if (chunk.sequence() > sequence) {
            throw new IOException("Eksik veya sıra dışı PDF parçası (beklenen: " + sequence
                    + ", gelen: " + chunk.sequence() + ").");
        }
        byte[] data = chunk.data();
        if (data.length > start.size() - received) {
            throw new IOException("PDF bildirilen boyutu aşıyor.");
        }
        output.write(data);
        received += data.length;
        sequence++;
    }

    public synchronized ReceivedFile finish(FileTransfer.End end) throws IOException {
        if (start == null) {
            throw new IOException("FILE_START olmadan FILE_END alındı.");
        }
        if (!start.fileId().equals(end.fileId())) {
            throw new IOException("FILE_END dosya kimliği uyuşmuyor.");
        }
        if (end.chunkCount() != sequence) {
            throw new IOException("Eksik veya fazla PDF parçası (bildirilen: " + end.chunkCount()
                    + ", alınan: " + sequence + ").");
        }
        if (received != start.size()) {
            throw new IOException("PDF boyutu eksik (beklenen: " + start.size()
                    + " byte, alınan: " + received + " byte).");
        }
        output.close();
        output = null;
        try (InputStream input = Files.newInputStream(temporary)) {
            if (!Arrays.equals(input.readNBytes(5), "%PDF-".getBytes(StandardCharsets.US_ASCII))) {
                throw new IOException("Gelen dosyada geçerli PDF başlığı (%PDF-) bulunamadı.");
            }
        } catch (IOException e) {
            abort();
            throw e;
        }
        ReceivedFile completed = new ReceivedFile(start, temporary);
        temporary = null; // Geçici dosyanın sahipliği artık ReceivedFile'da.
        start = null;
        received = 0;
        sequence = 0;
        return completed;
    }

    /** Yarım kalan aktarımı iptal eder; geçici .part dosyasını ayırır veya siler. */
    public synchronized void abort() throws IOException {
        FileTransfer.Start abortedMeta = start;
        try {
            if (output != null) output.close();
        } finally {
            output = null;
            start = null;
            received = 0;
            sequence = 0;
            if (temporary != null) {
                Path leftover = temporary;
                temporary = null;
                handleLeftover(leftover, abortedMeta);
            }
        }
    }

    private static void handleLeftover(Path leftover, FileTransfer.Start meta) throws IOException {
        String quarantineDir = System.getProperty(INCOMPLETE_DIR_PROPERTY);
        if (quarantineDir != null && !quarantineDir.isBlank()) {
            Path dir = Path.of(quarantineDir).toAbsolutePath().normalize();
            Files.createDirectories(dir);
            String name = (meta != null ? meta.fileId() : "unknown") + ".incomplete.part";
            Files.move(leftover, dir.resolve(name), StandardCopyOption.REPLACE_EXISTING);
        } else {
            Files.deleteIfExists(leftover);
        }
    }

    public synchronized FileTransfer.Start metadata() { return start; }
    public synchronized long receivedBytes() { return received; }

    @Override
    public synchronized void close() throws IOException {
        abort();
    }

    public static final class ReceivedFile implements AutoCloseable {
        private final FileTransfer.Start metadata;
        private final Path temporary;

        private ReceivedFile(FileTransfer.Start metadata, Path temporary) {
            this.metadata = metadata;
            this.temporary = temporary;
        }

        public FileTransfer.Start metadata() { return metadata; }

        /** Var olan bir dosyayı sessizce ezmez; başarısız kayıtta geçici kopya korunur. */
        public synchronized void saveTo(Path destination) throws IOException {
            Files.copy(temporary, destination);
        }

        @Override
        public synchronized void close() throws IOException { Files.deleteIfExists(temporary); }

        @Override
        public String toString() { return metadata.fileName() + " (" + metadata.size() + " byte)"; }
    }
}