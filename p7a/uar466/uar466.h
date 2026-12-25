/*
 * The CVE-2026-143466 endgame's internal contract.
 *
 * The engine file is the upstream template's, kept as close to it as the
 * project's loader needs: main renamed, parameters read from the profile
 * instead of kernel_params.h, and its ptrace/root_payload handoff replaced by
 * the endgame the rest of the project already uses (plant a real uid-0 cred,
 * then run the shared KernelSU late-load stage).
 *
 * Only the PFN-oracle chain is shipped.  The template's other chain reads
 * kernel memory through an oops on /proc/sys/debug/exception-trace, which
 * needs panic_on_oops=0 - every Android build sets it to 1, so that path is
 * unusable here and the engine never selects it.
 */
#ifndef UAR466_H
#define UAR466_H

/* The engine (src/uar_143466_lpe.c).  argv is ignored beyond argv[1], which
 * the template uses as a UDS fill phase. */
int uar466_engine_main(int argc, char **argv);

/*
 * Called by the engine once the kernel writes have landed and the process is
 * uid 0 with the selinux flag cleared.  Does not return on success: it execs
 * the KernelSU stage in a worker and parks this process.
 */
void uar466_endgame(unsigned long cred, unsigned long slide);

/*
 * Writes /data/local/tmp/ksu_stage.sh for the given KMI.  Implemented in
 * p7a/timer_p7a.c so manager discovery and the late-load flag matrix live in
 * one place instead of being copied into every endgame.
 */
int timer_ksu_stage_write(const char *ksu_kmi);

#endif
