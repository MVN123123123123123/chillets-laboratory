package dev.birrii.lab;

import android.os.ParcelFileDescriptor;

/**
 * The boundary between the app and the process Shizuku starts as the shell
 * user (uid 2000, u:r:shell:s0). Everything the app cannot do as
 * untrusted_app happens on the other side of this interface.
 */
interface IUserService {
    /**
     * Bumped whenever this interface changes. A service process started by an
     * older build answers 0 to version() and null to every method added since,
     * so the app checks this before it trusts anything else.
     */
    const int VERSION = 3;

    /** Called by Shizuku when it tears the user service down. */
    void destroy() = 16777114;

    /**
     * Runs one command through /system/bin/sh in the shell-user domain and
     * returns its combined stdout and stderr.
     */
    String run(String command) = 1;

    /**
     * Device and shell state as key=value lines: uid, kernel, pagesize,
     * selinux, seccomp.
     */
    String info() = 2;

    /**
     * Creates the parent directory and opens path for writing as the shell
     * user, handing the descriptor back to the app. The app writes the bytes
     * through it, so the binder transaction size limit never applies and a
     * multi-megabyte binary needs no chunking.
     */
    ParcelFileDescriptor openWrite(String path) = 3;

    /**
     * Makes tempPath executable, renames it to targetPath, and returns the
     * sha256 of what landed there. The rename is atomic within the directory,
     * so a half-written file never takes the final name.
     */
    String install(String tempPath, String targetPath) = 4;

    /** The VERSION this process was built with, 0 when it predates the method. */
    int version() = 5;
}
