package dev.birrii.lab;

import java.util.Locale;

/**
 * The record the exploit keeps in its own directory while it runs: one line,
 * replaced whole at each step.
 *
 * It is here for the case the log cannot cover. The log is a pipe buffer that a
 * reboot takes with it, while this line is on disk before the step that might
 * take the phone down - so after the reboot, "entered and never reported back"
 * is still readable. That is the difference between "it failed" and "it died in
 * the uinput oracle", which is the only thing worth knowing about a panic.
 */
final class RunStatus {

    /** The stages in the order the exploit enters them, and what to call them. */
    private static final String[][] STAGES = {
            {"start", "starting"},
            {"guard", "the boot guard"},
            {"kaslr", "the KASLR leak"},
            {"anchor", "the host anchor"},
            {"oracle", "the uinput oracle"},
            {"cred", "the credential swap"},
            {"shell", "the uid-0 shell"},
            {"late-load", "the in-place exec"},
            {"module", "the module load"},
            {"policy", "the policy patch"},
            {"manager", "the manager"},
            {"done", "the handover"},
    };

    final String stage;
    /** ok, begin, fail or refused. */
    final String result;
    final String detail;
    final double seconds;
    final int pid;

    private RunStatus(String stage, String result, String detail, double seconds, int pid) {
        this.stage = stage;
        this.result = result;
        this.detail = detail;
        this.seconds = seconds;
        this.pid = pid;
    }

    /** The last record in the text, or null when there is none. */
    static RunStatus parse(String text) {
        if (text == null) {
            return null;
        }
        RunStatus last = null;
        for (String line : text.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("stage=")) {
                RunStatus parsed = parseLine(trimmed);
                if (parsed != null) {
                    last = parsed;
                }
            }
        }
        return last;
    }

    private static RunStatus parseLine(String line) {
        String stage = "";
        String result = "";
        String detail = "";
        double seconds = 0;
        int pid = 0;
        for (String field : line.split(" ")) {
            int at = field.indexOf('=');
            if (at < 0) {
                continue;
            }
            String key = field.substring(0, at);
            String value = field.substring(at + 1);
            if (key.equals("stage")) {
                stage = value;
            } else if (key.equals("result")) {
                result = value;
            } else if (key.equals("detail")) {
                detail = value;
            } else if (key.equals("seconds")) {
                try {
                    seconds = Double.parseDouble(value);
                } catch (NumberFormatException ignored) {
                    seconds = 0;
                }
            } else if (key.equals("pid")) {
                try {
                    pid = Integer.parseInt(value);
                } catch (NumberFormatException ignored) {
                    pid = 0;
                }
            }
        }
        return stage.isEmpty() || result.isEmpty()
                ? null : new RunStatus(stage, result, detail, seconds, pid);
    }

    /** The whole handover landed. Nothing short of this counts as a root run. */
    boolean ok() {
        return stage.equals("done") && result.equals("ok");
    }

    /** The exploit declined before touching anything: not a failure. */
    boolean refused() {
        return result.equals("refused");
    }

    /** Entered and never reported back: the run died in that stage. */
    boolean stopped() {
        return result.equals("begin");
    }

    boolean failed() {
        return result.equals("fail");
    }

    /** Whether the record shows the forged credential was installed. */
    boolean swapped() {
        int cred = order("cred");
        return order(stage) > cred || (stage.equals("cred") && result.equals("ok"));
    }

    /** "the uinput oracle" - the stage name a person can read. */
    String label() {
        for (String[] row : STAGES) {
            if (row[0].equals(stage)) {
                return row[1];
            }
        }
        return stage;
    }

    private static int order(String name) {
        for (int i = 0; i < STAGES.length; i++) {
            if (STAGES[i][0].equals(name)) {
                return i;
            }
        }
        return -1;
    }

    /** One line for the log: where it is, and how it got there. */
    String describe() {
        StringBuilder text = new StringBuilder(label());
        if (refused()) {
            text.append(": refused (").append(detail).append(')');
        } else if (stopped()) {
            text.append(": entered, never reported back");
        } else if (failed()) {
            text.append(": failed");
            if (!detail.isEmpty()) {
                text.append(" (").append(detail).append(')');
            }
        } else {
            text.append(": ").append(result);
        }
        if (seconds > 0) {
            text.append(String.format(Locale.US, ", %.1fs", seconds));
        }
        if (pid > 0) {
            text.append(", pid ").append(pid);
        }
        return text.toString();
    }
}
