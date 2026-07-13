#include "benchmark.h"
#include <sys/socket.h>
#include <sys/ptrace.h>

bench_run_t *bench_run_create(const char *label, bench_category_t cat,
                               exec_mode_t mode, policy_decision_t pol,
                               uint32_t iters) {
    bench_run_t *run = calloc(1, sizeof(bench_run_t));
    if (!run) return NULL;

    strncpy(run->label, label, MAX_LABEL_LEN - 1);
    run->category   = cat;
    run->mode       = mode;
    run->policy     = pol;
    run->iterations = iters;
    run->samples    = calloc(iters, sizeof(sample_t));
    if (!run->samples) { free(run); return NULL; }

    sysinfo_get_kernel_version(run->kernel_ver, sizeof(run->kernel_ver));
    sysinfo_get_mac_type(run->mac_type, sizeof(run->mac_type));
    sysinfo_get_distro(run->distro, sizeof(run->distro));
    sysinfo_get_timestamp(run->timestamp, sizeof(run->timestamp));
    return run;
}

void bench_run_destroy(bench_run_t *run) {
    if (!run) return;
    free(run->samples);
    free(run);
}

// Warm up: populate CPU caches and branch predictor before measurement.
// Note: this does NOT guarantee the MAC policy cache (e.g. SELinux AVC)
// is populated, since AVC entries are keyed by SID and our warmup syscalls
// may use different SIDs than the actual measurement loop.
void bench_run_warmup(bench_category_t cat, uint32_t warmup_iters) {
    int fd, ret;
    for (uint32_t i = 0; i < warmup_iters; i++) {
        switch (cat) {
            case BENCH_NETWORK:
                fd = socket(AF_INET, SOCK_STREAM, 0);
                if (fd >= 0) close(fd);
                break;
            case BENCH_PTRACE:
                ret = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
                (void)ret;
                break;
            case BENCH_SETUID:
                ret = seteuid(geteuid());
                (void)ret;
                break;
        }
    }
    __asm__ volatile("" ::: "memory");
}
