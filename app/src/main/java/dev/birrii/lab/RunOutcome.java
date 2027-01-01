package dev.birrii.lab;

/**
 * What the exploit's own log says happened, read instead of trusting the exit
 * status: every stage of the run prints its own line, and the interesting ones
 * come after the point where a failure could still exit 0.
 *
 * A successful run ends with root in the manager's context, after the manager's
 * module was loaded live and its policy patched:
 *
 * <pre>
 * [+] cred == real_cred (cap_effective=0x1ffffffffff)
 * [+] exec late-load in place (cred == real_cred)
 * [*] module Live after 43 polls
 * [*] policy patch rc=0
 * uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0
 * [*] manager pid -1 -&gt; 10735 (launch calls=1)
 * [+] TOTAL_SECONDS=4.5
 * </pre>
 *
 * The order matters: the late-load hands the process on with the swapped
 * credentials already in place, so the module markers cannot appear without the
 * swap. What can appear without them is a swapped credential and nothing else,
 * which is why the two are reported apart.
 */
final class RunOutcome {

    /** Credentials were swapped for init_cred. */
    final boolean swapped;
    /** The shell ended as root, which is the swap having worked. */
    final boolean root;
    /** The manager's module went live, or the process ended in its context. */
    final boolean manager;
    /** The run reached its own last line. */
    final boolean finished;
    /** Seconds the exploit reported, or null. */
    final String seconds;

    private RunOutcome(boolean swapped, boolean root, boolean manager, boolean finished,
                       String seconds) {
        this.swapped = swapped;
        this.root = root;
        this.manager = manager;
        this.finished = finished;
        this.seconds = seconds;
    }

    /** Root and the manager, which is the whole point of the run. */
    boolean ok() {
        return root && manager;
    }

    /** Credentials moved but the manager never came up: a run to look at. */
    boolean partial() {
        return !ok() && (root || swapped);
    }

    /**
     * One line for the log. The exit status stays in the message because it is
     * the only thing that says how far a failing run did not get.
     */
    String summary(int exit) {
        StringBuilder text = new StringBuilder();
        if (ok()) {
            text.append("root, manager live");
        } else if (partial()) {
            text.append(swapped
                    ? "credentials swapped but the manager did not come up"
                    : "root without the manager");
        } else {
            text.append("no root");
        }
        if (seconds != null) {
            text.append(" in ").append(seconds).append(" s");
        }
        text.append(" (exit ").append(exit < 0 ? "none" : Integer.toString(exit));
        if (!finished) {
            text.append(", the last line never printed");
        }
        return text.append(")").toString();
    }

    /**
     * The stages in the order the exploit prints them, which is also the order
     * they happen in: the live card shows the furthest one the log reached.
     */
    private static final String[][] STAGES = {
            {"[*] profile=", "Starting"},
            {"[stats] mode=", "Reading the profile"},
            {"[+] worker.func", "Computing the slide"},
            {"oracle hit", "Reclaiming the socket slot"},
            {"[+] self cell", "Cell placed"},
            {"[+] uinput dev", "Finding the input device"},
            {"[+] uinput trigger armed", "Trigger armed"},
            {"[+] cpu0 runqueue", "Reading the run queue"},
            {"[+] init_cred", "Reading init_cred"},
            {"[+] task pointer verified", "Task verified"},
            {"SELinux permissive", "SELinux permissive"},
            {"[+] forged cred", "Forging credentials"},
            {"[+] cred == real_cred", "Credentials swapped"},
            {"[+] exec late-load in place", "Handing over to the manager"},
            {"module Live after", "Manager module live"},
            {"policy patch rc=0", "Policy patched"},
            {"uid=0(root)", "Root in the manager context"},
            {"[+] TOTAL_SECONDS=", "Finished"},
    };

    /** The furthest stage the log has reached, or null before the first line. */
    static String stage(String output) {
        String text = output == null ? "" : output;
        String stage = null;
        int at = -1;
        for (String[] row : STAGES) {
            int found = text.lastIndexOf(row[0]);
            if (found > at) {
                at = found;
                stage = row[1];
            }
        }
        return stage;
    }

    static RunOutcome parse(String output) {
        String text = output == null ? "" : output;
        boolean swapped = text.contains("cred == real_cred");
        boolean root = text.contains("uid=0(root)");
        boolean module = text.contains("module Live after") && text.contains("policy patch rc=0");
        boolean context = text.contains("context=u:r:ksu:s0");
        boolean finished = text.contains("TOTAL_SECONDS=");
        return new RunOutcome(swapped, root, module || context, finished,
                value(text, "TOTAL_SECONDS="));
    }

    private static String value(String text, String marker) {
        int at = text.lastIndexOf(marker);
        if (at < 0) {
            return null;
        }
        int end = text.indexOf('\n', at);
        String value = text.substring(at + marker.length(),
                end < 0 ? text.length() : end).trim();
        return value.isEmpty() ? null : value;
    }
}
