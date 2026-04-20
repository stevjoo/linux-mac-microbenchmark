#include "benchmark.h"
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>

// Measures ptrace() ATTACH + PEEKDATA + DETACH latency.
// LSM hooks exercised: security_ptrace_access_check()
//
// A fresh child process is forked each iteration to guarantee a clean
// state. The total ATTACH→PEEK→DETACH sequence is timed as one unit
// because it represents the full lifecycle of a debugging operation.
//
// ALLOW: ptrace permitted by policy; attach succeeds.
// DENY:  policy blocks ptrace; PTRACE_ATTACH returns EPERM.

static pid_t create_target(void) {
    pid_t pid = fork();
    if (pid == 0) { while (1) pause(); _exit(0); }
    return pid;
}

int bench_ptrace(bench_run_t *run) {
    if (!run) return -1;

    bench_run_warmup(BENCH_PTRACE, WARMUP_ITERATIONS);

    for (uint32_t i = 0; i < run->iterations; i++) {
        if (run->mode == MODE_DELAYED) sleep(DELAYED_SLEEP_SEC);

        pid_t target = create_target();
        if (target < 0) {
            run->samples[i] = (sample_t){ 0, -1, errno };
            continue;
        }
        usleep(1000); // let child enter pause()

        uint64_t t0 = get_time_ns();

        long ret = ptrace(PTRACE_ATTACH, target, NULL, NULL);
        int  saved_errno = errno;

        if (ret == 0) {
            int ws;
            waitpid(target, &ws, 0);
            ptrace(PTRACE_PEEKDATA, target, (void *)0, NULL);
            ptrace(PTRACE_DETACH,   target, NULL, NULL);
            saved_errno = errno;
        }

        uint64_t t1 = get_time_ns();

        kill(target, SIGKILL);
        waitpid(target, NULL, 0);

        run->samples[i].latency_ns  = t1 - t0;
        run->samples[i].syscall_ret = (int)ret;
        run->samples[i].errno_val   = saved_errno;
    }

    bench_compute_stats(run);
    return 0;
}