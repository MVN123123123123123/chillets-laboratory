package dev.birrii.lab;

import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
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

    private static final String TAG = "BirriiLabService";

    /**
     * The exploit takes about five seconds in real_cred mode, so twenty leaves
     * room without letting a wedged run hold the binder call open.
     */
    private static final long RUN_TIMEOUT_MS = 20_000;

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
    public ParcelFileDescriptor openWrite(String path) throws RemoteException {
        File file = new File(path);
        File parent = file.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new RemoteException("could not create " + parent);
        }
        try {
            return ParcelFileDescriptor.open(file,
                    ParcelFileDescriptor.MODE_CREATE
                            | ParcelFileDescriptor.MODE_WRITE_ONLY
                            | ParcelFileDescriptor.MODE_TRUNCATE);
        } catch (FileNotFoundException e) {
            throw new RemoteException("could not open " + path + ": " + e);
        }
    }

    @Override
    public String install(String tempPath, String targetPath) throws RemoteException {
        File temp = new File(tempPath);
        File target = new File(targetPath);
        try {
            Os.chmod(temp.getAbsolutePath(), 0700);
        } catch (ErrnoException e) {
            throw new RemoteException("chmod failed on " + tempPath + ": " + e);
        }
        if (!temp.renameTo(target)) {
            throw new RemoteException("could not move " + tempPath + " to " + targetPath);
        }
        try {
            return PayloadStore.sha256(target);
        } catch (IOException e) {
            throw new RemoteException("could not hash " + targetPath + ": " + e);
        }
    }

    @Override
    public int version() {
        return VERSION;
    }

    @Override
    public String info() {
        StringBuilder sb = new StringBuilder();
        sb.append("uid=").append(uid()).append('\n');
        sb.append("kernel=").append(kernel()).append('\n');
        sb.append("pagesize=").append(pageSize()).append('\n');
        sb.append("selinux=").append(selinux()).append('\n');
        sb.append("seccomp=").append(seccomp()).append('\n');
        sb.append("version=").append(VERSION).append('\n');
        sb.append("pid=").append(android.os.Process.myPid()).append('\n');
        sb.append("apk=").append(System.getProperty("java.class.path", "?")).append('\n');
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
