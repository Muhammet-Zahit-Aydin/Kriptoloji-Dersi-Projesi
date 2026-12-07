package common;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/** Zaman damgalı ve seviyeli sade sunucu log yardımcısı. */
public final class ServerLogger {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    private ServerLogger() { }

    public static void info(String tag, String message) {
        log("INFO ", tag, message, false);
    }

    public static void warn(String tag, String message) {
        log("WARN ", tag, message, false);
    }

    public static void error(String tag, String message) {
        log("ERROR", tag, message, true);
    }

    private static void log(String level, String tag, String message, boolean stderr) {
        String safeMessage = message == null ? "-" : message.replace('\r', ' ').replace('\n', ' ');
        String line = "[" + LocalTime.now().format(TIME) + "] [" + level + "] [" + tag + "] " + safeMessage;
        if (stderr) {
            System.err.println(line);
        } else {
            System.out.println(line);
        }
    }
}