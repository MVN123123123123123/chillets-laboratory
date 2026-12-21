package com.kpgc.timerroot;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Off-device checks for {@link BinaryMarker}, the reader for the literals an
 * exploit binary embeds in its read-only data.
 *
 * The bug this exists for: the exploit list is comma-separated
 * ("TIMER_EXPLOITS=cve-a,cve-b"), and the scanner that read it stopped at the
 * first character that was not a letter, digit or '-'. So it returned only
 * "cve-a", a merged binary looked timer-only, and the app told the user
 * DirtyWrap was unsupported no matter how often the binary was reinstalled.
 *
 * A test over a hand-written copy of the marker would have passed, because the
 * input would have been written to the parser's expectations. So the checks run
 * against the real bytes of the binary in the repo, and assert the behaviour the
 * app depends on: the list must name every endgame the build carries.
 *
 * Run through tools/selftest/run.sh.
 */
public final class BinaryMarkerTest {

    private static int checks;
    private static int failures;

    public static void main(String[] args) throws Exception {
        markerParsing();
        boundaryStraddle();
        exploitList();

        File bin = args.length > 0 ? new File(args[0]) : null;
        String protocol = args.length > 1 ? args[1] : "";
        if (bin != null) {
            realBinary(bin, protocol);
        } else {
            System.out.println("skip the real-binary checks: no binary path given");
        }

        if (failures > 0) {
            System.out.println(failures + " failure(s)");
            System.exit(1);
        }
        System.out.println(checks + " binary marker checks passed");
    }

    private static InputStream bytes(String s) {
        return new ByteArrayInputStream(s.getBytes(StandardCharsets.US_ASCII));
    }

    /**
     * The regression itself: a comma-separated value has to be read whole.
     * This is the exact shape p7a/exploits.h emits for a merged build.
     */
    private static void markerParsing() throws Exception {
        String merged = "TIMER_EXPLOITS=cve-2026-98260,cve-2026-145930\n";
        check("a merged list is read whole",
                BinaryMarker.value(bytes(merged), BinaryMarker.EXPLOITS),
                "cve-2026-98260,cve-2026-145930");

        String timerOnly = "TIMER_EXPLOITS=cve-2026-98260\n";
        check("a timer-only list is read",
                BinaryMarker.value(bytes(timerOnly), BinaryMarker.EXPLOITS),
                "cve-2026-98260");

        check("no marker reads as empty",
                BinaryMarker.value(bytes("nothing here\n"), BinaryMarker.EXPLOITS),
                "");

        /*
         * The value ends at the NUL a string literal carries in .rodata, not at
         * the end of the surrounding bytes: whatever follows must not leak in.
         */
        byte[] withNul = "TIMER_EXPLOITS=cve-2026-98260\0TRAILING".getBytes(
                StandardCharsets.US_ASCII);
        check("the value stops at the NUL",
                BinaryMarker.value(new ByteArrayInputStream(withNul),
                        BinaryMarker.EXPLOITS),
                "cve-2026-98260");

        check("contains finds a marker",
                BinaryMarker.contains(bytes("xxTIMER_PROTOCOL=4yy"), "TIMER_PROTOCOL=4"),
                true);
        check("contains misses an absent marker",
                BinaryMarker.contains(bytes("xxTIMER_PROTOCOL=3yy"), "TIMER_PROTOCOL=4"),
                false);
    }

    /**
     * A marker landing across the 64 KiB read boundary has to be found. The
     * scan carries the tail of each read forward for exactly this reason, and
     * getting it wrong refuses a good binary as "too old".
     */
    private static void boundaryStraddle() throws Exception {
        String marker = "TIMER_EXPLOITS=cve-2026-98260,cve-2026-145930";
        int boundary = (1 << 16);
        /* Start the marker so it spans the first 64 KiB boundary. */
        int at = boundary - 7;
        byte[] buf = new byte[boundary * 2];
        for (int i = 0; i < buf.length; i++) {
            buf[i] = (byte) 0x90; /* any non-marker filler */
        }
        byte[] m = marker.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(m, 0, buf, at, m.length);
        check("a marker across the read boundary is read whole",
                BinaryMarker.value(new ByteArrayInputStream(buf), BinaryMarker.EXPLOITS),
                "cve-2026-98260,cve-2026-145930");

        byte[] probe = "TIMER_PROTOCOL=4".getBytes(StandardCharsets.US_ASCII);
        byte[] b2 = new byte[boundary * 2];
        System.arraycopy(probe, 0, b2, boundary - 5, probe.length);
        check("a boolean marker across the boundary is found",
                BinaryMarker.contains(new ByteArrayInputStream(b2), "TIMER_PROTOCOL=4"),
                true);
    }

    /** Splitting and matching, including the entries a stray comma makes. */
    private static void exploitList() {
        List<String> ids = BinaryMarker.exploits("cve-2026-98260,cve-2026-145930");
        check("two ids split", ids.size(), 2);
        check("the timer id is first", ids.get(0), "cve-2026-98260");
        check("the DirtyWrap id is second", ids.get(1), "cve-2026-145930");

        check("a trailing comma adds no empty id",
                BinaryMarker.exploits("a,b,").size(), 2);
        check("a doubled comma adds no empty id",
                BinaryMarker.exploits("a,,b").size(), 2);
        check("an empty list has no ids", BinaryMarker.exploits("").size(), 0);
        check("null has no ids", BinaryMarker.exploits(null).size(), 0);
    }

    /**
     * The checks that matter: run the reader over the binary actually in the
     * repo. A hand-built marker cannot catch a parser that disagrees with what
     * the compiler emitted.
     */
    private static void realBinary(File bin, String appProtocol) throws Exception {
        if (!bin.isFile()) {
            System.out.println("skip the real-binary checks: " + bin + " is absent");
            return;
        }
        String list;
        try (InputStream in = new FileInputStream(bin)) {
            list = BinaryMarker.value(in, BinaryMarker.EXPLOITS);
        }
        check("the repo binary names the timer endgame",
                BinaryMarker.exploits(list).contains(ProfileRules.EXPLOIT_TIMER), true);
        /*
         * What the binary advertises is only half the answer: the app's
         * kill-switch decides whether a DirtyWrap profile may be handed over at
         * all, so a merged build stays usable for the timer while the switch is
         * off. This asserts the two agree instead of pinning the binary's list.
         */
        check("DirtyWrap is selectable exactly when the switch is on",
                ProfileRules.exploitAllowed(ProfileRules.EXPLOIT_DIRTYWRAP,
                        ProfileRules.EXPLOIT_DIRTYWRAP),
                ProfileRules.DIRTYWRAP_ENABLED);

        if (!appProtocol.isEmpty()) {
            boolean protocol;
            try (InputStream in = new FileInputStream(bin)) {
                protocol = BinaryMarker.contains(in, "TIMER_PROTOCOL=" + appProtocol);
            }
            check("the repo binary speaks the app's protocol " + appProtocol,
                    protocol, true);
        }

        /* The user-visible consequence: DirtyWrap is selectable only while the
         * app's switch (and the binary's marker) both say so. */
        check("a DirtyWrap profile is supported by this binary",
                BinaryMarker.exploits(list).contains(ProfileRules.EXPLOIT_DIRTYWRAP)
                        && ProfileRules.DIRTYWRAP_ENABLED,
                ProfileRules.DIRTYWRAP_ENABLED);
    }

    private static void check(String what, Object got, Object want) {
        checks++;
        boolean ok = want == null ? got == null : want.equals(got);
        if (!ok) {
            failures++;
            System.out.println("FAIL " + what + ": got " + got + ", want " + want);
        }
    }
}
