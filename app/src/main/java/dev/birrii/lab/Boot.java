package dev.birrii.lab;

import android.os.SystemClock;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Which boot the app is in. A run's result belongs to the boot it happened in:
 * nothing the exploit did survives a reboot, so the card has to fall back to
 * Shizuku's state once the machine starts over.
 *
 * The kernel's boot_id answers exactly. Reading it is not allowed on every
 * device, so the fallback is the wall clock minus the monotonic clock - the
 * boot's own start time, which does not move within a session.
 */
final class Boot {

    private static final String PROC = "/proc/sys/kernel/random/boot_id";
    private static final String ANCHOR = "anchor:";

    private Boot() {
    }

    static String id() {
        String raw = raw();
        if (!raw.isEmpty()) {
            return "proc:" + raw;
        }
        return ANCHOR + (System.currentTimeMillis() - SystemClock.elapsedRealtime()) / 60000L;
    }

    /**
     * The id as the kernel prints it, which is the form the exploit writes to
     * its own boot file. Empty when the file cannot be read, and then the
     * exploit's record can be neither confirmed nor denied.
     */
    static String raw() {
        try {
            return new String(Files.readAllBytes(new File(PROC).toPath()),
                    StandardCharsets.UTF_8).trim();
        } catch (Throwable ignored) {
            return "";
        }
    }

    /**
     * A pair of boot ids from id(). Two anchors are minute-granular by
     * construction, so they are allowed to differ by one; anything else has to
     * match exactly.
     */
    static boolean same(String stored, String current) {
        if (stored == null || current == null) {
            return false;
        }
        if (stored.equals(current)) {
            return true;
        }
        if (stored.startsWith(ANCHOR) && current.startsWith(ANCHOR)) {
            try {
                long a = Long.parseLong(stored.substring(ANCHOR.length()));
                long b = Long.parseLong(current.substring(ANCHOR.length()));
                return Math.abs(a - b) <= 1;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return false;
    }
}
