package common.metrics;

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.net.Socket;

/** ObjectStream çerçeveleme byte'ları dahil gerçek TCP uygulama akışını sayar. */
public final class CountingStreams {
    private final CountedInput rawInput;
    private final CountedOutput rawOutput;
    private final ObjectInputStream input;
    private final ObjectOutputStream output;
    private final long inputHeaderBytes;
    private final long outputHeaderBytes;

    public CountingStreams(Socket socket) throws IOException {
        rawOutput = new CountedOutput(socket.getOutputStream());
        output = new ObjectOutputStream(rawOutput);
        output.flush();
        rawInput = new CountedInput(socket.getInputStream());
        input = new ObjectInputStream(rawInput);
        // Java akış başlıkları ayrı tutulur; sayaçlar seçim paketinden itibaren başlar.
        inputHeaderBytes = rawInput.count;
        outputHeaderBytes = rawOutput.count;
    }

    public ObjectInputStream input() { return input; }
    public ObjectOutputStream output() { return output; }
    public long receivedBytes() { return rawInput.count - inputHeaderBytes; }
    public long sentBytes() { return rawOutput.count - outputHeaderBytes; }

    private static final class CountedInput extends FilterInputStream {
        long count;
        CountedInput(InputStream input) { super(input); }
        public int read() throws IOException {
            int value = in.read();
            if (value >= 0) count++;
            return value;
        }
        public int read(byte[] bytes, int offset, int length) throws IOException {
            int read = in.read(bytes, offset, length);
            if (read > 0) count += read;
            return read;
        }
        public long skip(long length) throws IOException {
            long skipped = in.skip(length);
            count += skipped;
            return skipped;
        }
    }

    private static final class CountedOutput extends FilterOutputStream {
        long count;
        CountedOutput(OutputStream output) { super(output); }
        public void write(int value) throws IOException {
            out.write(value);
            count++;
        }
        public void write(byte[] bytes, int offset, int length) throws IOException {
            // super.write kullanılsa tek-byte write da çağrılıp iki kez sayılabilir.
            out.write(bytes, offset, length);
            count += length;
        }
    }
}
