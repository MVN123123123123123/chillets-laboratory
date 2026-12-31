package com.kpgc.timerroot;

import android.system.Os;
import android.util.Log;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.util.concurrent.TimeUnit;

/**
 * Runs inside the process Shizuku starts as the shell user (uid 2000,
 * u:r:shell:s0).
 *
 * An app is untrusted_app, so anything that needs the shell identity - reading
 * tracefs, /proc entries owned by system, running a shell - has to happen
 * here. The app talks to this class over {@link IUserService}.
 */
public class UserService extends IUserService.Stub {

    private static final String TAG = "ChilletLabService";

    /** Long enough for a slow command, short enough to not hang the app. */
    private static final long RUN_TIMEOUT_MS = 30_000;

    @Override
    public void destroy() {
        Log.i(TAG, "user service destroyed");
    }

    @Override
    public String run(String command) {
        if (command == null || command.trim().isEmpty()) {
            return "";
        }
        return exec(command, RUN_TIMEOUT_MS);
    }

    @Override
    public String info() {
        StringBuilder sb = new StringBuilder();
        sb.append("uid=").append(uid()).append('\n');
        sb.append("kernel=").append(kernel()).append('\n');
        sb.append("pagesize=").append(pageSize()).append('\n');
        sb.append("selinux=").append(selinux()).append('\n');
        sb.append("seccomp=").append(seccomp()).append('\n');
        return sb.toString();
    }

    /**
     * Runs a command with sh, draining the stream on a helper thread so a
     * chatty command cannot block the binder call before the timeout applies.
     */
    private static String exec(String command, long timeoutMs) {
        Process process = null;
        try {
            process = new ProcessBuilder("/system/bin/sh", "-c", command)
                    .redirectErrorStream(true)
                    .start();
            process.getOutputStream().close();

            final Process running = process;
            final StringBuilder out = new StringBuilder();
            Thread reader = new Thread(() -> {
                try (BufferedReader stream = new BufferedReader(
                        new InputStreamReader(running.getInputStream()))) {
                    char[] buffer = new char[4096];
                    int read;
                    while ((read = stream.read(buffer)) > 0) {
                        synchronized (out) {
                            out.append(buffer, 0, read);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }, "user-service-output");
            reader.setDaemon(true);
            reader.start();

            boolean finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            reader.join(1000);
            synchronized (out) {
                return finished
                        ? out.toString()
                        : out + "\n[timed out after " + timeoutMs + " ms]";
            }
        } catch (Throwable t) {
            return "error: " + t;
        } finally {
            if (process != null) {
                process.destroy();
            }
        }
    }

    private static String uid() {
        try {
            return String.valueOf(Os.getuid());
        } catch (Throwable t) {
            return "?";
        }
    }

    private static String kernel() {
        String version = System.getProperty("os.version", "");
        if (!version.isEmpty()) {
            return version;
        }
        String uname = exec("uname -r", 5000).trim();
        return uname.isEmpty() ? "?" : uname;
    }

    private static String pageSize() {
        String size = exec("getconf PAGESIZE 2>/dev/null", 5000).trim();
        return size.isEmpty() ? "?" : size;
    }

    /** SELinux mode; the kernel only exposes it as 1/0 in this file. */
    private static String selinux() {
        try (FileInputStream in = new FileInputStream("/sys/fs/selinux/enforce");
             BufferedReader reader = new BufferedReader(new InputStreamReader(in))) {
            String line = reader.readLine();
            return line != null && "1".equals(line.trim()) ? "enforcing" : "permissive";
        } catch (Throwable t) {
            return "?";
        }
    }

    /** Seccomp mode of this process, straight out of its own status file. */
    private static String seccomp() {
        try (FileInputStream in = new FileInputStream("/proc/self/status");
             BufferedReader reader = new BufferedReader(new InputStreamReader(in))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith("Seccomp:")) {
                    String value = line.substring("Seccomp:".length()).trim();
                    if ("0".equals(value)) {
                        return "disabled";
                    }
                    if ("2".equals(value)) {
                        return "filter";
                    }
                    return value;
                }
            }
        } catch (Throwable ignored) {
        }
        return "?";
    }
}
