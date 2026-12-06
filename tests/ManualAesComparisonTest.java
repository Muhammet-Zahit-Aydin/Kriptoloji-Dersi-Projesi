package tests;

import common.crypto.ManualAes128;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

/** Compares one identical AES-128 block and key with the JCA implementation. */
public final class ManualAesComparisonTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final String TRANSFORMATION = "AES/ECB/NoPadding";
    private static final String KEY_HEX = "000102030405060708090a0b0c0d0e0f";
    private static final String INPUT_HEX = "00112233445566778899aabbccddeeff";
    private static final String EXPECTED_HEX = "69c4e0d86a7b0430d8cdb78070b4c55a";
    private ManualAesComparisonTest() { }

    public static void main(String[] args) throws Exception {
        byte[] key = HEX.parseHex(KEY_HEX), input = HEX.parseHex(INPUT_HEX), expected = HEX.parseHex(EXPECTED_HEX);
        byte[] manualActual = ManualAes128.encryptBlock(input, key);
        Cipher javaAes = Cipher.getInstance(TRANSFORMATION);
        javaAes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        byte[] javaActual = javaAes.doFinal(input);
        report(input, key, expected, manualActual, javaActual);
        check(Arrays.equals(expected, manualActual), "Manual AES did not match the FIPS 197 expected output");
        check(Arrays.equals(expected, javaActual), "Java AES did not match the FIPS 197 expected output");
        check(Arrays.equals(manualActual, javaActual), "Manual AES and Java AES outputs differ");

        byte[] manualRecovered = ManualAes128.decryptBlock(manualActual, key);
        Cipher javaDecrypt = Cipher.getInstance(TRANSFORMATION);
        javaDecrypt.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
        byte[] javaRecovered = javaDecrypt.doFinal(javaActual);
        check(Arrays.equals(input, manualRecovered), "Manual AES block decryption failed");
        check(Arrays.equals(input, javaRecovered), "Java AES block decryption failed");
        System.out.println("PASS: identical 16-byte input and key produced the FIPS 197 output in manual and Java AES.");
        System.out.println("PASS: manual and Java AES block decryption recovered the original input.");
    }

    private static void report(byte[] input, byte[] key, byte[] expected, byte[] manual, byte[] java) {
        System.out.println("VECTOR=FIPS 197 AES-128 block vector");
        System.out.println("INPUT_HEX=" + HEX.formatHex(input));
        System.out.println("KEY_HEX=" + HEX.formatHex(key));
        System.out.println("EXPECTED_HEX=" + HEX.formatHex(expected));
        System.out.println("MANUAL_ACTUAL_HEX=" + HEX.formatHex(manual));
        System.out.println("JAVA_ACTUAL_HEX=" + HEX.formatHex(java));
        System.out.println("JAVA_TRANSFORMATION=" + TRANSFORMATION);
        System.out.println("MODE=single-block AES (no chaining)");
        System.out.println("PADDING=none");
        System.out.println("IV=none");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
