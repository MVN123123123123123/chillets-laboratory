package com.kpgc.timerroot;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads the plain-text markers an exploit binary embeds in its read-only data.
 *
 * These are the app's only way to identify a binary it did not build: the
 * installed copy lives on /data/local/tmp, so the app reads it as bytes and
 * looks for a literal. That makes the scan worth its own class - it is pure
 * Java with no Android types, so tools/selftest can drive it against the real
 * bytes of a built binary instead of trusting a hand-written string.
 *
 * Two markers matter:
 *
 *  - "TIMER_PROTOCOL=" (a number) says which app/binary interface the build
 *    speaks.
 *  - "TIMER_EXPLOITS=" (a comma-separated list of CVE ids) says which endgames
 *    the build carries. A timer-only build omits DirtyWrap, so the list is what
 *    stops a DirtyWrap profile being handed to a binary that cannot run it.
 */
final class BinaryMarker {

    /** The literal a merged binary embeds before its exploit list. */
    static final String EXPLOITS = "TIMER_EXPLOITS=";

    private BinaryMarker() {
    }

    /**
     * The value written after {@code prefix}, or "" when the stream holds no
     * such marker.
     *
     * The value ends at the first byte that is not a CVE id character, which
     * includes the NUL terminator and the newline a string literal carries.
     * ',' has to be part of the value: an exploit list is comma-separated, and
     * dropping it at the first comma silently turns a merged binary into a
     * timer-only one. That is exactly the bug this class was extracted to kill,
     * so the character rule lives here, in one place, with a test.
     */
    static String value(InputStream in, String prefix) throws IOException {
        byte[] want = prefix.getBytes(StandardCharsets.US_ASCII);
        byte[] buf = new byte[1 << 16];
        /* A marker can straddle a read boundary, so carry its tail forward. */
        int keep = want.length - 1;
        int carry = 0;
        int n;
        while ((n = in.read(buf, carry, buf.length - carry)) > 0) {
            int len = carry + n;
            int at = indexOf(buf, len, want);
            if (at >= 0) {
                StringBuilder found = new StringBuilder();
                int i = at + want.length;
                while (i < len) {
                    char c = (char) (buf[i] & 0xff);
                    if (!isValueChar(c)) {
                        break;
                    }
                    found.append(c);
                    i++;
                }
                return found.toString();
            }
            carry = Math.min(keep, len);
            System.arraycopy(buf, len - carry, buf, 0, carry);
        }
        return "";
    }

    /** True for the bytes a CVE id (and the list it sits in) is made of. */
    static boolean isValueChar(char c) {
        return c == '-' || c == ',' || Character.isLetterOrDigit(c);
    }

    /**
     * True when the stream contains {@code marker} anywhere in its bytes.
     *
     * A marker can straddle the 64 KiB read boundary, so the tail of each
     * read is carried into the next one; without that a marker landing on the
     * boundary would look absent and refuse a perfectly good binary.
     */
    static boolean contains(InputStream in, String marker) throws IOException {
        byte[] want = marker.getBytes(StandardCharsets.US_ASCII);
        byte[] buf = new byte[1 << 16];
        int keep = Math.max(0, want.length - 1);
        int carry = 0;
        int n;
        while ((n = in.read(buf, carry, buf.length - carry)) > 0) {
            int len = carry + n;
            if (indexOf(buf, len, want) >= 0) {
                return true;
            }
            carry = Math.min(keep, len);
            System.arraycopy(buf, len - carry, buf, 0, carry);
        }
        return false;
    }

    /**
     * Splits a "TIMER_EXPLOITS=cve-a,cve-b" value into its ids.
     *
     * Empty entries are dropped, so a trailing comma or a stray double comma
     * cannot make an empty id match a profile that names no exploit.
     */
    static List<String> exploits(String list) {
        List<String> out = new ArrayList<>();
        if (list == null) {
            return out;
        }
        for (String s : list.split(",")) {
            String id = s.trim();
            if (!id.isEmpty()) {
                out.add(id);
            }
        }
        return out;
    }

    /** Plain substring search over the first {@code len} bytes of a buffer. */
    private static int indexOf(byte[] hay, int len, byte[] needle) {
        int last = len - needle.length;
        outer:
        for (int i = 0; i <= last; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
