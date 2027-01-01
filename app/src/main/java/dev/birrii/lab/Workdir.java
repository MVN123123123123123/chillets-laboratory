package dev.birrii.lab;

import android.content.Context;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * The shell-side copy of the pair, where the exploit can actually run: the app
 * is untrusted_app and the shell cannot read app-private files, so the bytes
 * have to cross over.
 *
 * The directory is left in place between runs, and a run only copies when the
 * hashes no longer match what the app downloaded. That is what makes the reuse
 * safe: /data/local/tmp survives reboots and even uninstalls, so a stale pair
 * from an older release can still be sitting there.
 */
final class Workdir {

    static final String PATH = "/data/local/tmp/cve99491";
    static final String EXPLOIT = PATH + "/" + PayloadStore.EXPLOIT;
    static final String PROFILE = PATH + "/" + PayloadStore.PROFILE;

    /**
     * The run's output, kept beside the directory rather than in it: the
     * directory holds the pair and nothing else. The app reads this file while
     * the run is in flight to say what stage it reached.
     */
    static final String RUN_LOG = "/data/local/tmp/cve99491.run.log";

    /**
     * The boot id the exploit records in its own directory before it arms
     * anything, and refuses a second run against. It is the authority on
     * whether this boot has already fired, not a flag kept by the app.
     */
    static final String FIRED = PATH + "/exp.bootid";

    /** The exploit's own log, written with fsync per line, so it survives a panic. */
    static final String EXPLOIT_LOG = PATH + "/exp2.log";

    /**
     * One line the exploit replaces whole at each step: the stage it is in, and
     * whether that step reported back. It is the only thing that says where a
     * run died, because a reboot empties the pipe the log was written to.
     */
    static final String STATUS = PATH + "/status";

    /** What {@link #probe()} puts between the record and the log. */
    static final String PROBE_SPLIT = "\n--log--\n";

    /** Written first, renamed onto the real name once the bytes are all there. */
    private static final String TEMP = ".new";

    /**
     * Both are fixed for now. The mode is what the exploit is built to use, and
     * the manager is the package it hands root to; neither is a user choice yet.
     */
    static final String MODE = "real_cred";
    static final String MANAGER = "com.sukisu.nova";

    /**
     * The whole workflow depends on this: the service Shizuku starts runs as
     * the shell user, the files are chmod 700 owned by it, and the exploit only
     * means anything from that identity.
     */
    static final int SHELL_UID = 2000;

    private Workdir() {
    }

    /**
     * Reads the two lines sha256sum prints. A missing or unparsable line counts
     * as a mismatch, which sends the caller down the copy path.
     */
    static boolean matches(String sha256sumOutput, String exploitHash, String profileHash) {
        if (sha256sumOutput == null || exploitHash == null || profileHash == null) {
            return false;
        }
        boolean exploit = false;
        boolean profile = false;
        for (String line : sha256sumOutput.split("\n")) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length < 2) {
                continue;
            }
            if (parts[1].endsWith("/" + PayloadStore.EXPLOIT)
                    && parts[0].equalsIgnoreCase(exploitHash)) {
                exploit = true;
            } else if (parts[1].endsWith("/" + PayloadStore.PROFILE)
                    && parts[0].equalsIgnoreCase(profileHash)) {
                profile = true;
            }
        }
        return exploit && profile;
    }

    /** True when the directory already holds exactly the pair the app downloaded. */
    static boolean current(Context context, IUserService service, String tag)
            throws RemoteException {
        String output = service.run("sha256sum " + EXPLOIT + " " + PROFILE + " 2>/dev/null");
        return matches(output,
                PayloadStore.storedHash(context, tag, PayloadStore.EXPLOIT),
                PayloadStore.storedHash(context, tag, PayloadStore.PROFILE));
    }

    /** Copies both files of one release through the service; null or what went wrong. */
    static String copy(Context context, IUserService service, String tag) {
        String error = push(service, PayloadStore.exploit(context, tag), EXPLOIT);
        if (error != null) {
            return PayloadStore.EXPLOIT + ": " + error;
        }
        error = push(service, PayloadStore.profile(context, tag), PROFILE);
        if (error != null) {
            return PayloadStore.PROFILE + ": " + error;
        }
        return null;
    }

    private static String push(IUserService service, File source, String target) {
        ParcelFileDescriptor descriptor;
        try {
            descriptor = service.openWrite(target + TEMP);
        } catch (RemoteException e) {
            return "open failed: " + e.getMessage();
        }
        if (descriptor == null) {
            return "the service answered nothing: it is probably still the previous build";
        }
        try (InputStream in = new FileInputStream(source);
             OutputStream out = new ParcelFileDescriptor.AutoCloseOutputStream(descriptor)) {
            byte[] buffer = new byte[256 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
        } catch (IOException e) {
            return "write failed: " + e.getMessage();
        }
        try {
            String landed = service.install(target + TEMP, target);
            String expected = PayloadStore.sha256(source);
            return expected.equalsIgnoreCase(landed == null ? "" : landed.trim())
                    ? null : "hash mismatch: " + landed + " instead of " + expected;
        } catch (IOException | RemoteException e) {
            return "install failed: " + e.getMessage();
        }
    }

    /** "2000" from `id -u`, whatever the trailing newline looks like. */
    static boolean isShell(String uidOutput) {
        return uidOutput != null && uidOutput.trim().equals(String.valueOf(SHELL_UID));
    }

    /** The invocation, with the status echoed so the app can read how it ended. */
    /**
     * The output goes to RUN_LOG and is printed afterwards, so the app can read
     * the file while the run is still going and still receive the whole text at
     * the end. rc is read before anything else runs, and the exit line is
     * printed before the log so it is in the output even if the log is cut.
     */
    static String command() {
        return "rm -f " + RUN_LOG + " " + STATUS + "; cd " + PATH + " && ./" + PayloadStore.EXPLOIT
                + " --mode=" + MODE
                + " --profile ./" + PayloadStore.PROFILE
                + " --manager " + MANAGER
                + " > " + RUN_LOG + " 2>&1; rc=$?;"
                + " echo \"[exit $rc]\"; cat " + RUN_LOG
                + "; printf '\\n[status]\\n'; cat " + STATUS + " 2>/dev/null";
    }

    /**
     * The record and the log in one round trip, record first, for the watch that
     * follows a run: the record moves the moment a step is entered, the log only
     * once the step has flushed a line.
     */
    static String probe() {
        return "cat " + STATUS + " 2>/dev/null; printf '" + PROBE_SPLIT.replace("\n", "\\n")
                + "'; cat " + RUN_LOG + " 2>/dev/null";
    }

    static String run(IUserService service) throws RemoteException {
        return service.run(command());
    }

    /**
     * The status of the last command, or -1 when the output never reached the
     * echo - a timeout or a panic leaves no line behind.
     */
    static int exitCode(String output) {
        if (output == null) {
            return -1;
        }
        int at = output.lastIndexOf("[exit ");
        int end = at < 0 ? -1 : output.indexOf(']', at);
        if (end < 0) {
            return -1;
        }
        try {
            return Integer.parseInt(output.substring(at + 6, end).trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * Removes the payload and nothing else. exp.bootid is the exploit's record
     * of the boot it fired in, and deleting it would let a second run start in
     * the same boot - the one thing the exploit refuses, because the kernel
     * state the first run left behind is what makes a second one dangerous.
     */
    static String clear(IUserService service) throws RemoteException {
        return service.run("rm -f " + EXPLOIT + " " + PROFILE);
    }
}
