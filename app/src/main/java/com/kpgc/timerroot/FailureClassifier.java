package com.kpgc.timerroot;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Turns one exploit run's console text into a machine-readable failure
 * signature.
 *
 * The exploit already separates two very different kinds of bad outcome, and
 * they are told apart by wording, not by exit code:
 *
 *  - a structural gate, which is a property of the device or the profile.
 *    Wrong timer_site, a conf whose release does not match uname -r, a slab
 *    whose object size is not a multiple of timer_alloc, a kmem event the
 *    kernel will not enable. These cannot be bad luck: the same run on the
 *    same build fails the same way every time, and a fix means new constants.
 *
 *  - a race, which the exploit itself calls retryable. The free landed after
 *    the burst, the fake cred spilled the slab, the trigger exec'd before the
 *    killer saw it. The exploit already retries these, and a single one says
 *    nothing about the build.
 *
 * This class only decides what a single run proved. What the app does with
 * that is {@link RunDiagnostics}: a run it calls real arms the prompt that
 * offers the user a log bundle, and so does a device that keeps failing
 * without ever being called real.
 */
final class FailureClassifier {

    /** Race noise. One occurrence is not evidence of anything. */
    static final int RACY = 0;
    /** A write or an endgame that failed; needs a second look before believing it. */
    static final int STRONG = 1;
    /** A structural mismatch. Fails identically on the next run, so one is enough. */
    static final int DETERMINISTIC = 2;

    private static final int MAX_SIGS = 6;
    /**
     * The exploit's plant loop bound in p7a/timer_p7a.c ("for a < 6"). Losing
     * every one of them is the retry budget exhausted, which is evidence,
     * unlike a single lost race. Keep in step with the C loop.
     */
    private static final int FULL_PLANT_ATTEMPTS = 6;
    /**
     * How many "[force] ..." gate lines a forced run keeps as its detail. The
     * binary emits at most one per gate it skipped and there are only a few,
     * so this is a guard against a corrupted log, not a real limit.
     */
    private static final int FORCE_LINES = 6;

    static final class Verdict {
        /** The run reached its goal. No failure signatures at all. */
        final boolean ok;
        /** The signature a human should read first, or "ok". */
        final String primary;
        /** Certainty of {@link #primary}, 0..2. */
        final int certainty;
        /** True when this single run is already proof, not a suspicion. */
        final boolean real;
        /** Highest plant attempt number the log mentions, 0 when none ran. */
        final int attempts;
        /** One line explaining the verdict, for the log and the manifest. */
        final String why;

        Verdict(boolean ok, String primary, int certainty, boolean real,
                int attempts, String why) {
            this.ok = ok;
            this.primary = primary;
            this.certainty = certainty;
            this.real = real;
            this.attempts = attempts;
            this.why = why;
        }

        String certaintyName() {
            switch (certainty) {
                case DETERMINISTIC:
                    return "structural";
                case STRONG:
                    return "strong";
                default:
                    return "racy";
            }
        }
    }

    private static final class Sig {
        final String id;
        final int certainty;
        /** Any one of these is enough. */
        final String[] needles;
        /** When set, must also be present: narrows a needle that is too common. */
        final String require;

        Sig(String id, int certainty, String require, String... needles) {
            this.id = id;
            this.certainty = certainty;
            this.require = require;
            this.needles = needles;
        }
    }

    /*
     * Table order is priority, so the structural gates come before the races
     * they tend to hide behind: a wrong profile usually also exhausts the
     * plant, and the profile is the thing worth reading.
     *
     * Every needle is a literal from p7a/timer_p7a.c or UserService.java. A
     * port that renames a line must update it here too, or the signature
     * silently drops to "unknown".
     */
    private static final Sig[] SIGS = {
            // ---- structural: the profile or the kernel's feature set is wrong.
            new Sig("conf_unreadable", DETERMINISTIC, null,
                    "cannot open conf:"),
            new Sig("conf_missing_fields", DETERMINISTIC, null,
                    "conf missing required fields"),
            new Sig("conf_release_mismatch", DETERMINISTIC, null,
                    "conf release mismatch", "conf release prefix mismatch"),
            new Sig("conf_page_mismatch", DETERMINISTIC, null,
                    "conf page size mismatch"),
            new Sig("conf_bad_slab", DETERMINISTIC, null,
                    "conf page/slab size is not a power of two"),
            new Sig("conf_samsung_invalid", DETERMINISTIC, null,
                    "samsung profile missing defex_creds_hash",
                    "samsung profile targets",
                    "--samsung requires a samsung_mode=1 profile"),
            new Sig("profile_selfcheck_failed", DETERMINISTIC, null,
                    "[selfcheck] FAIL "),
            new Sig("cpu_pin_denied", DETERMINISTIC, null,
                    "cannot pin to cpu"),
            new Sig("trace_event_disabled", DETERMINISTIC, "kmem:",
                    "is not enabled ("),
            new Sig("no_kmem_records", DETERMINISTIC, null,
                    "holds no kmem_cache_alloc record"),
            new Sig("timer_alloc_wrong", DETERMINISTIC, null,
                    "none with bytes_req"),
            new Sig("timer_site_wrong", DETERMINISTIC, null,
                    "no call_site has page offset",
                    /* the page offset occurred, but two sites tie: the profile
                     * itself is ambiguous on this image */
                    "distinct call_sites with no clear majority",
                    /* pre-6.18 binaries matched the 21-bit tail */
                    "no call_site has low21",
                    "text layout differs from the profile"),
            new Sig("slab_geometry_wrong", DETERMINISTIC, null,
                    "is not a multiple of timer_alloc"),
            new Sig("binary_old", DETERMINISTIC, null,
                    "does not understand --conf",
                    "BREAKING CHANGE: Chillet's Laboratory app is too old"),
            new Sig("binary_rejected", DETERMINISTIC, null,
                    "installed exploit rejected for this kernel",
                    "timer is not installed"),
            new Sig("no_profile_matched", DETERMINISTIC, null,
                    "kernel conf matched uname -r = "),
            new Sig("profile_override_dropped", STRONG, null,
                    "profile override ", "ignored: "),

            // ---- structural: the chain verified a write and it did not take.
            /*
             * These two gates are the only ones that read the target word back
             * (/sys/fs/selinux/enforce, the child's CapEff) after a successful
             * plant, so they can tell the two kinds of loss apart:
             *
             *   "[!] selinux verify miss" -> the payload landed, the word did
             *   not change. The profile's target is wrong for this kernel, so
             *   no retry will fix it: structural.
             *
             *   the park with no verify line -> all six plants lost their race,
             *   which says nothing about the profile: racy, below.
             *
             * The `require` is what makes that distinction; without it the park
             * alone would be called structural and the prompt would fire on a
             * phone that simply had six slow frees.
             */
            new Sig("ksu_selinux_plant_failed", DETERMINISTIC,
                    "[!] selinux verify miss",
                    "no verified selinux plant"),
            new Sig("ksu_cap_plant_failed", DETERMINISTIC,
                    "[!] cap verify miss",
                    "no verified cap plant"),
            /*
             * The chain's own setup steps. Each prints a specific "[-] ..." line
             * before it parks, so name the step rather than letting the generic
             * "[-] stage " signature report a write that never happened.
             */
            new Sig("ksu_env_missing", DETERMINISTIC, null,
                    "[-] KSU env missing"),
            new Sig("ksu_ko_patch_failed", DETERMINISTIC, null,
                    "[-] ko_patch failed"),
            new Sig("ksu_finit_failed", DETERMINISTIC, null,
                    "[-] finit failed ret="),
            new Sig("ksu_module_not_live", DETERMINISTIC, null,
                    "module is not live in /proc/modules"),

            // ---- strong: one write or stage failed. Believe it once a second
            //      boot or a second device says the same thing.
            /*
             * The cred/SELinux endgame names the word it failed to write. These
             * sit before the generic "[-] stage " entry so the diagnosis says
             * which write was lost instead of just "stage_write_failed": on a
             * failed root the useful question is whether the cred swap, the
             * SELinux disarm or the post-erase uid repair is what gave up.
             */
            new Sig("cred_swap_failed", STRONG, null,
                    "fake cred write failed"),
            new Sig("defex_hash_clear_failed", STRONG, null,
                    "defex hash clear failed"),
            new Sig("fake_uid_repair_failed", STRONG, null,
                    "fake uid fix failed"),
            new Sig("fake_euid_repair_failed", STRONG, null,
                    "fake euid fix failed"),
            /*
             * A fake-cred probe that matches none of the states the endgame
             * can explain (uid/euid 0, the original 2000/2000, or the erased
             * uid with euid 0) parks instead of feeding another plant into an
             * unknown cred.
             */
            new Sig("invalid_fake_cred_probe", STRONG, null,
                    "invalid fake cred probe"),
            new Sig("panic_on_warn_write_failed", STRONG, null,
                    "panic_on_warn write failed"),
            /*
             * Named before the generic stage signature: the binary prints both
             * "[-] stage selinux failed" and "selinux write failed", and the
             * second one says which write it was.
             */
            new Sig("selinux_write_failed", STRONG, null,
                    "selinux write failed"),
            /*
             * Only the failure forms: the exploit also prints "[+] stage <what>
             * target=..." on every successful write, so a needle of "] stage "
             * would mark a healthy run as a failed write. Both failure lines
             * start with "[-] stage " and are the only two that matter.
             */
            new Sig("stage_write_failed", STRONG, null,
                    "[-] stage "),
            new Sig("kaslr_missing", STRONG, null,
                    "no KASLR slide"),
            new Sig("child_task_missing", STRONG, null,
                    "child task not leaked"),
            new Sig("spray_pool_empty", STRONG, null,
                    "no spray sockets"),
            new Sig("base_calibration_failed", STRONG, null,
                    "base calibration failed"),
            new Sig("cred_leak_failed", STRONG, null,
                    "cred leak failed"),
            new Sig("page_events_missing", STRONG, null,
                    "page event ids not found"),
            /*
             * run_plant() returns with no log line of its own when the scan
             * simply found too few records, and the outer loop retries. That is
             * race noise, and the signature lives with the other racy ones
             * below. When the scan explains itself instead, the records it saw
             * were the wrong size or at the wrong call_site, which no retry
             * fixes - covered by timer_alloc_wrong and timer_site_wrong above.
             */
            new Sig("buffer_size_denied", STRONG, null,
                    "buffer_size_kb write failed"),
            new Sig("cred_write_lost", STRONG, null,
                    "cred writes did not land",
                    "child did not reach euid 0"),
            new Sig("setuid_failed", STRONG, null,
                    "not euid 0; not running a shell"),
            /*
             * A child that dies inside the credential endgame leaves no
             * report and exits with status 0 (a silent vendor-guard kill,
             * not a signal). The `require` keeps a healthy run, which does
             * print `child exit status=0` after the report, out of this.
             */
            new Sig("child_died_in_endgame", STRONG, "child exit status=0",
                    "child report missing",
                    "child died before it could report"),
            new Sig("shell_exec_failed", STRONG, null,
                    "shell exec failed errno="),
            new Sig("samsung_domain_failed", STRONG, null,
                    "init-domain switch failed",
                    "[samsung] bind mount failed",
                    "[samsung] unshare failed"),
            new Sig("ksu_not_loaded", STRONG, null,
                    "KernelSU did not load",
                    "KernelSU failed"),
            new Sig("shizuku_unavailable", STRONG, null,
                    "Shizuku did not start",
                    "could not bind the Shizuku user service",
                    "Shizuku permission is not granted"),
            /*
             * Catch-all for a chain that returned instead of parking: the run
             * holds no zombies, so the specific "no verified ..." park lines
             * above are never reached and nothing named the stage. It sorts
             * last in the band so any specific gate still wins.
             */
            new Sig("ksu_chain_failed", STRONG, null, "KSU_CHAIN_FAIL"),

            // ---- racy: the exploit itself retries these.
            new Sig("plant_exhausted", RACY, null,
                    "no successful plant", "no euid plant"),
            /*
             * The SELinux/cap gates only reach their park after six plants that
             * each landed. Without a verify-miss line nothing showed the profile
             * wrong, so this is the retry budget running out - a race - and it
             * is named here rather than under the structural gates so the racy
             * band keeps its meaning.
             */
            new Sig("ksu_selinux_plant_exhausted", RACY, null,
                    "no verified selinux plant"),
            new Sig("ksu_cap_plant_exhausted", RACY, null,
                    "no verified cap plant"),
            /*
             * The remaining chain gates only check that the plant itself
             * landed (no read-back of the target word), so their park means
             * six plants in a row lost their race. Named for the same reason
             * as the two above: an unnamed park reads as unknown_failure.
             */
            new Sig("ksu_sigchk_plant_exhausted", RACY, null,
                    "no verified sigchk plant"),
            new Sig("ksu_blacklist_plant_exhausted", RACY, null,
                    "no verified blacklist plant"),
            new Sig("ksu_loader_plant_exhausted", RACY, null,
                    "no loader uid/gid plant"),
            new Sig("plant_no_zombie", RACY, null,
                    "no zombie; holding child"),
            new Sig("plant_exec_succeeded", RACY, null,
                    "exec succeeded (status="),
            new Sig("plant_reap_odd", RACY, null,
                    "reap status not SIGKILL"),
            new Sig("plant_burst_missed", RACY, null,
                    "burst missed; holding zombie"),
            new Sig("plant_scan_missed", RACY, null,
                    "victim not captured", "victim index missing"),
            new Sig("fake_cred_spill", RACY, null,
                    "fake cred spills"),
            new Sig("plant_uid_not_zero", RACY, null,
                    "left child uid=", "left child euid="),
            new Sig("plant_io_failed", RACY, null,
                    "pipe failed", "fork failed", "ack failed",
                    "exec tid not received", "timer go failed",
                    "trigger never ready", "child probe failed"),
    };

    private FailureClassifier() {
    }

    /**
     * The loader's own error, as `[ksu] logcat …` / `[ksu] kmsg …` lines carry
     * it, or null when the log has none.
     *
     * `ksud late-load` daemonizes before it loads anything (KernelSU 3.3.0+),
     * so the module load runs in a detached grandchild whose stdout is
     * /dev/null: its rc says only that the fork worked and every real error
     * goes to logcat under the KernelSU tag. The stage copies that logcat (and
     * the matching kmsg lines) into the run log, so the reason a load failed is
     * available even though the loader itself stayed silent.
     *
     * Returns one line, because callers append it to a one-sentence failure.
     */
    static String loaderError(String text) {
        if (text == null) {
            return null;
        }
        String first = null;
        final String logcatPrefix = "[ksu] logcat ";
        final String kmsgPrefix = "[ksu] kmsg ";
        for (String line : text.split("\n")) {
            String t = line.trim();
            /*
             * The stage prints this alongside the loader output.  With
             * kptr_restrict=2 every `/proc/kallsyms` address reads 0, so
             * ksuinit has nothing to relocate the module against and the load
             * fails without saying anything useful: kallsymsGate() reports
             * that separately, so skip the line here.
             */
            if (t.startsWith("[ksu] kptr_restrict=2")) {
                continue;
            }
            String body;
            if (t.startsWith(logcatPrefix)) {
                body = t.substring(logcatPrefix.length()).trim();
            } else if (t.startsWith(kmsgPrefix)) {
                body = t.substring(kmsgPrefix.length()).trim();
            } else {
                continue;
            }
            // Drop the logcat level/tag columns.
            body = body.replaceFirst("^[VDIWEF]/(?:KernelSU)?\\s*:?\\s*", "");
            body = body.replaceFirst("^KernelSU\\s*:?\\s*", "");
            /*
             * kmsg lines carry one or two bracketed timestamp/CPU groups
             * (`[    0.926858][   T82] kernelsu: Unknown symbol ...`). Strip
             * them so the message itself is what reaches the user.
             */
            body = body.replaceFirst("^(?:\\[[^\\]]*\\]\\s*)+", "");
            if (body.isEmpty() || body.startsWith("---------")) {
                continue;
            }
            if (first == null) {
                first = body;
            }
            /*
             * A load failure names itself: an unknown symbol, a vermagic
             * rejection or an init_module error is what the user has to act
             * on, so prefer one of those over the daemon's first chatter.
             */
            String lower = body.toLowerCase();
            if (lower.contains("unknown symbol") || lower.contains("vermagic")
                    || lower.contains("init_module")
                    || lower.contains("invalid module")
                    || lower.contains("no symbol version")
                    || lower.contains("symbol map has no non-zero")) {
                return clip(body);
            }
        }
        return first == null ? null : clip(first);
    }

    /**
     * The best one-line explanation of why a KernelSU load failed, or null.
     *
     * Prefers the loader's own words ("Unknown symbol …", a vermagic
     * rejection) and falls back to the gate that silences them.
     */
    static String ksuLoadReason(String text) {
        String err = loaderError(text);
        if (err != null) {
            return err;
        }
        return kallsymsGate(text);
    }

    /**
     * A kptr_restrict=2 gate the stage reported alongside the loader output,
     * or null when it did not. Kept separate from loaderError() because that
     * returns the loader's own words; this is the gate that silences them.
     */
    static String kallsymsGate(String text) {
        return text != null && text.contains("[ksu] kptr_restrict=2")
                ? "kptr_restrict=2 zeroes /proc/kallsyms, so the loader had no"
                        + " addresses to bind the module against"
                : null;
    }

    private static String clip(String s) {
        return s.length() <= 160 ? s : s.substring(0, 157) + "...";
    }

    /**
     * @param text the run's console text
     * @param ok   whether the caller's own success test passed. It is passed
     *             in rather than inferred from the text: a successful run's
     *             log still contains every racy line of the attempts that lost
     *             before the winning one, so scanning for a success marker
     *             cannot tell a win from a near-miss.
     */
    static Verdict classify(String text, boolean ok) {
        String body = text == null ? "" : text;
        int attempts = attempts(body);

        if (ok) {
            return new Verdict(true, "ok", RACY, false, attempts,
                    "run reached its goal");
        }

        /*
         * Under --force the binary prefixes every gate it deliberately skipped
         * with "[force] ". Those lines contain the plain refusal wording too,
         * so without this the tested run would be reported as a hard profile
         * mismatch - a real failure the operator already knows about. A forced
         * run is a test, so it gets its own signature and the skipped gates are
         * kept as the detail.
         *
         * real = true because the gate that was skipped is itself the fact:
         * the profile did not match, by definition, or nothing would have been
         * skipped. That is enough to offer the bundle on its own - the user who
         * forced a profile is the one who wants the result in an issue.
         */
        List<String> forced = forceLines(body);
        if (!forced.isEmpty()) {
            StringBuilder why = new StringBuilder();
            for (String line : forced) {
                if (why.length() > 0) {
                    why.append('\n');
                }
                why.append(line);
            }
            return new Verdict(false, "profile_forced", DETERMINISTIC, true,
                    attempts, why.toString());
        }

        List<String> matched = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        Set<String> promoted = new LinkedHashSet<>();
        /* null until a signature matches, so the first match always wins. */
        String primary = null;
        int certainty = RACY;
        for (Sig sig : SIGS) {
            if (!hits(body, sig)) {
                continue;
            }
            if (!seen.add(sig.id)) {
                continue;
            }
            matched.add(sig.id);
            /*
             * Table order is priority within a certainty band, so the first
             * racy match must win over later racy ones: a run that exhausted
             * its plants should read "plant_exhausted", not the last race
             * symptom that happened to be listed after it. A strictly stronger
             * signature still replaces the placeholder or a weaker primary.
             */
            if (primary == null || certainty < sig.certainty) {
                certainty = sig.certainty;
                primary = sig.id;
            }
        }
        /*
         * Six exhausted attempts is the whole retry budget, not one unlucky
         * race: the exploit's own loop treats a lost race as worth another
         * try, so losing all six says the free is landing nowhere. Promote it
         * out of the racy bucket, and record the promotion so the cascade
         * count below treats it as strong rather than racy.
         */
        if (matched.contains("plant_exhausted") && attempts >= FULL_PLANT_ATTEMPTS) {
            if (certainty < STRONG) {
                certainty = STRONG;
                primary = "plant_exhausted";
            }
            promoted.add("plant_exhausted");
        }
        if (matched.size() > MAX_SIGS) {
            matched = new ArrayList<>(matched.subList(0, MAX_SIGS));
        }

        /*
         * What a single run can prove. A structural gate is proof on its own;
         * a cascade (two or more distinct non-racy signatures in one run) is
         * too, because nothing lucky produces both. Anything else waits for
         * a second boot to see it again before the prompt is offered.
         */
        int strongSigs = 0;
        for (String id : matched) {
            int c = certaintyOf(id);
            if (c >= STRONG || promoted.contains(id)) {
                strongSigs++;
            }
        }
        boolean real;
        String why;
        if (matched.isEmpty()) {
            real = false;
            why = "no known signature; run ended without root and without a "
                    + "recognised line";
        } else if (certainty == DETERMINISTIC) {
            real = true;
            why = "structural gate " + primary + "; fails identically on the next run";
        } else if (strongSigs >= 2) {
            real = true;
            why = strongSigs + " independent failures in one run (cascade)";
        } else if (promoted.contains("plant_exhausted")) {
            /*
             * Losing every attempt the exploit is willing to make is not one
             * unlucky race: the loop retries precisely because a lost race is
             * worth another try, so exhausting it says the free is landing
             * nowhere. That is a report on its own.
             */
            real = true;
            why = "all " + attempts + " plant attempts lost; the free is not"
                    + " landing";
        } else {
            real = false;
            why = "single " + primary + " after " + attempts
                    + " plant attempt(s); not proof of anything on its own";
        }
        /* The placeholder only survives a run that matched nothing at all. */
        if (primary == null) {
            primary = "unknown_failure";
        }
        return new Verdict(false, primary, certainty, real, attempts, why);
    }

    /**
     * The line that explains why a detached stage exited before it parked,
     * or null when the log has nothing to quote.
     *
     * The exploit's `fake` stage parks on every path that reaches the plant,
     * so the supervisors learn about an early exit from the process being
     * gone, not from a specific wording. This only picks the reason out of
     * the short log the aborted process left: the last refusal line if there
     * is one, otherwise the last line that is not the startup banner.
     */
    static String abortReason(String text) {
        String refusal = null;
        String last = null;
        if (text == null) {
            return null;
        }
        for (String line : text.split("\n")) {
            String t = line.trim();
            if (t.isEmpty()) {
                continue;
            }
            if (t.startsWith("[-] ")) {
                refusal = t;
            }
            if (!t.startsWith("=== start") && !t.startsWith("[+] ")) {
                last = t;
            }
        }
        return refusal != null ? refusal : last;
    }

    private static int certaintyOf(String id) {
        for (Sig sig : SIGS) {
            if (sig.id.equals(id)) {
                return sig.certainty;
            }
        }
        return RACY;
    }

    private static boolean hits(String body, Sig sig) {
        if (sig.require != null && !body.contains(sig.require)) {
            return false;
        }
        for (String needle : sig.needles) {
            if (body.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The highest plant attempt number the text mentions. The exploit prints
     * "plant attempt 4/6" per try and tags every plant line "plant3"; the
     * tag is zero-based, so a tag of 5 means the sixth attempt.
     */
    static int attempts(String text) {
        int best = 0;
        int i = 0;
        String key = "plant attempt ";
        while ((i = text.indexOf(key, i)) >= 0) {
            int j = i + key.length();
            int v = 0;
            int n = 0;
            while (j < text.length() && Character.isDigit(text.charAt(j)) && n < 3) {
                v = v * 10 + (text.charAt(j) - '0');
                j++;
                n++;
            }
            if (n > 0 && v > best) {
                best = v;
            }
            i = j;
        }
        int k = 0;
        while ((k = text.indexOf("] plant", k)) >= 0) {
            int j = k + 7;
            int v = 0;
            int n = 0;
            while (j < text.length() && Character.isDigit(text.charAt(j)) && n < 2) {
                v = v * 10 + (text.charAt(j) - '0');
                j++;
                n++;
            }
            if (n > 0 && v + 1 > best) {
                best = v + 1;
            }
            k = j;
        }
        return best;
    }

    /**
     * The "[force] ..." lines from a run, or an empty list when the run was not
     * forced. Bounded so a corrupted log cannot inflate the verdict: the binary
     * emits one line per skipped gate and there are only a handful.
     */
    private static List<String> forceLines(String body) {
        List<String> out = new ArrayList<>();
        for (String line : body.split("\n")) {
            String t = line.trim();
            if (!t.startsWith("[force] ")) {
                continue;
            }
            if (out.size() >= FORCE_LINES) {
                break;
            }
            out.add(t);
        }
        return out;
    }
}
