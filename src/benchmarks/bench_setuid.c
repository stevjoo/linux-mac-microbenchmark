#include "benchmark.h"
#include <sys/types.h>

// Measures setuid() privilege transition latency.
// LSM hooks exercised: security_task_fix_setuid()
//
// A UID toggle pattern (root <-> nobody or current <-> 0) is used so
// every iteration involves a real security context change, not a no-op.
//
// ALLOW: policy permits setuid; syscall succeeds (requires root).
// DENY:  policy blocks setuid; syscall returns EACCES/EPERM even when
//        the kernel capability check would otherwise pass.
//
// Run as root (sudo) for ALLOW results. Non-root execution still
// measures the kernel + MAC rejection path.

int bench_setuid(bench_run_t *run) {
    if (!run) return -1;

    uid_t orig = getuid();
    uid_t target = (run->policy == POLICY_ALLOW)
                   ? (orig == 0 ? 65534 : 0)  // toggle: root<->nobody
                   : 0;                         // deny: try escalate to root

    bench_run_warmup(BENCH_SETUID, WARMUP_ITERATIONS);

    for (uint32_t i = 0; i < run->iterations; i++) {
        if (run->mode == MODE_DELAYED) sleep(DELAYED_SLEEP_SEC);

        uint64_t t0 = get_time_ns();
        int ret = setuid(target);
        int saved_errno = errno;
        uint64_t t1 = get_time_ns();

        // Restore UID for next iteration
        if (ret == 0 && target != orig) {
            if (setuid(orig) != 0)
                fprintf(stderr, "[setuid] restore failed: %s\n", strerror(errno));
        }

        run->samples[i].latency_ns  = t1 - t0;
        run->samples[i].syscall_ret = ret;
        run->samples[i].errno_val   = saved_errno;
    }

    bench_compute_stats(run);
    return 0;
}