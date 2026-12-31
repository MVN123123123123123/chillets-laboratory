package com.kpgc.timerroot;

/**
 * The boundary between the app and the process Shizuku starts as the shell
 * user (uid 2000, u:r:shell:s0). Everything the app cannot do as
 * untrusted_app happens on the other side of this interface.
 */
interface IUserService {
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
}
