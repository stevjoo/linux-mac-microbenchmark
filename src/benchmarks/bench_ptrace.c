#include "benchmark.h"
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>

// Measures ptrace() PTRACE_ATTACH latency only (not the full lifecycle).
// LSM hook: security_ptrace_access_check()
//
// Design rationale: only ATTACH triggers the LSM access_check hook.
// PEEKDATA and DETACH on an already-attached process do NOT re-run the
// MAC check (the access decision is cached for the duration of the trace).
// Measuring only ATTACH isolates the MAC overhead from unrelated kernel work.
//
// A single long-lived child process is reused across all iterations to avoid
// fork() cost dominating the measurements. The child sits in pause() waiting
// for signals. After each ATTACH, we cleanly DETACH (outside the timed window)
// so the next iteration can ATTACH again.
//
// ALLOW: ptrace permitted by policy; ATTACH returns 0.
// DENY:  ptrace blocked by policy; ATTACH returns -1 with errno EPERM/EACCES.

static int validate_outcome(policy_decision_t expected, long ret, int err) {
    if (expected == POLICY_ALLOW) {
        return (ret == 0) ? 1 : 0;
    } else {
        return (ret < 0 && (err == EPERM || err == EACCES)) ? 1 : 0;
    }
}

static pid_t create_target(void) {
    pid_t pid = fork();
    if (pid == 0) {
        // Child: sit indefinitely waiting for ptrace operations
        while (1) pause();
        _exit(0);
    }
    return pid;
}

int bench_ptrace(bench_run_t *run) {
    if (!run) return -1;

    bench_run_warmup(BENCH_PTRACE, WARMUP_ITERATIONS);

    // Single target child reused across all iterations
    pid_t target = create_target();
    if (target < 0) {
        fprintf(stderr, "[ptrace] fork failed: %s\n", strerror(errno));
        return -1;
    }
    // Let the child fully settle into its pause() loop
    usleep(10000);  // 10ms

    for (uint32_t i = 0; i < run->iterations; i++) {
        if (run->mode == MODE_DELAYED) sleep(DELAYED_SLEEP_SEC);

        // ===== TIMED WINDOW: only PTRACE_ATTACH =====
        uint64_t t0 = get_time_ns();
        long ret = ptrace(PTRACE_ATTACH, target, NULL, NULL);
        uint64_t t1 = get_time_ns();
        int saved_errno = errno;
        // ===== END TIMED WINDOW =====

        // If attach succeeded, clean up outside the timed window
        if (ret == 0) {
            int ws;
            while (waitpid(target, &ws, WUNTRACED) < 0) {
                if (errno != EINTR) break;
            }
            // Ensure we only detach if it actually stopped
            if (WIFSTOPPED(ws)) {
                ptrace(PTRACE_DETACH, target, NULL, NULL);
            } else {
                ptrace(PTRACE_DETACH, target, NULL, NULL);
                kill(target, SIGCONT);
            }
        }

        run->samples[i].latency_ns  = t1 - t0;
        run->samples[i].syscall_ret = (int)ret;
        run->samples[i].errno_val   = saved_errno;
        run->samples[i].outcome_ok  = validate_outcome(run->policy, ret, saved_errno);
    }

    // Cleanup: terminate the target child
    kill(target, SIGKILL);
    waitpid(target, NULL, 0);

    bench_compute_stats(run);
    return 0;
}
