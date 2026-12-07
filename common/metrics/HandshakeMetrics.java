package common.metrics;

import java.security.GeneralSecurityException;

/** Tek el sıkışmanın duvar saati süresini ve asimetrik anahtar üretimini ölçer. */
public final class HandshakeMetrics implements AutoCloseable {
    // Sunucunun eşzamanlı oturumları birbirinin süresini değiştiremez.
    private static final ThreadLocal<HandshakeMetrics> CURRENT = new ThreadLocal<>();
    private final long startedNanos = System.nanoTime();
    private long finishedNanos;
    private long keyGenerationNanos;

    private HandshakeMetrics() { }

    public static HandshakeMetrics begin() {
        if (CURRENT.get() != null) {
            throw new IllegalStateException("Bu iş parçacığında zaten bir ölçüm var.");
        }
        HandshakeMetrics metrics = new HandshakeMetrics();
        CURRENT.set(metrics);
        return metrics;
    }

    @FunctionalInterface
    public interface KeyGeneration<T> {
        T generate() throws GeneralSecurityException;
    }

    /** Üretim yordamının tamamı ölçülür; soket bekleme veya anahtar kodlaması dahil değildir. */
    public static <T> T keyGeneration(KeyGeneration<T> action) throws GeneralSecurityException {
        HandshakeMetrics metrics = CURRENT.get();
        if (metrics == null) return action.generate();
        long started = System.nanoTime();
        try {
            return action.generate();
        } finally {
            metrics.keyGenerationNanos += System.nanoTime() - started;
        }
    }

    /** İstemcide ACK alındıktan, sunucuda ACK flush edildikten hemen sonra çağrılır. */
    public void finish() {
        if (finishedNanos == 0) finishedNanos = System.nanoTime();
    }

    public long exchangeNanos() {
        if (finishedNanos == 0) throw new IllegalStateException("Ölçüm henüz bitmedi.");
        return finishedNanos - startedNanos;
    }

    public long keyGenerationNanos() { return keyGenerationNanos; }

    @Override
    public void close() {
        CURRENT.remove();
    }
}
