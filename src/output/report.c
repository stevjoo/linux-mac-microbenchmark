#include "benchmark.h"

static const char *MODE_LBL[]   = { "Continuous", "Delayed (10s)" };
static const char *POLICY_LBL[] = { "ALLOW", "DENY" };
static const char *BENCH_LBL[]  = { "Network (socket+connect)",
                                     "Process (ptrace ATTACH)",
                                     "Privilege (setuid)" };

void report_print_run(const bench_run_t *run) {
    if (!run) return;
    printf("\n+--------------------------------------------------------------+\n");
    printf("| %-60s |\n", run->label);
    printf("+--------------------------------------------------------------+\n");
    printf("  MAC      : %s\n", run->mac_type);
    printf("  Distro   : %s\n", run->distro);
    printf("  Category : %s\n", BENCH_LBL[run->category]);
    printf("  Mode     : %s\n", MODE_LBL[run->mode]);
    printf("  Policy   : %s\n", POLICY_LBL[run->policy]);
    printf("  Kernel   : %s\n", run->kernel_ver);
    printf("  Time     : %s\n", run->timestamp);
    printf("  Iters    : %u  (valid: %lu  outliers: %lu)\n",
           run->iterations,
           (unsigned long)run->stats.valid_samples,
           (unsigned long)run->stats.outliers_removed);
    printf("  Outcomes : %lu expected  %lu UNEXPECTED\n",
           (unsigned long)run->stats.expected_outcomes,
           (unsigned long)run->stats.unexpected_outcomes);

    // CRITICAL warning if the policy behavior doesn't match expectations.
    // This catches the case where DENY runs were configured but no actual
    // MAC policy was loaded, so the syscalls behaved like ALLOW.
    double unexpected_pct = 100.0 * (double)run->stats.unexpected_outcomes
                            / (double)run->iterations;
    if (unexpected_pct > 5.0) {
        printf("\n  !!! WARNING: %.1f%% of iterations had unexpected outcome.\n",
               unexpected_pct);
        printf("      For %s policy with MAC=%s, this likely means:\n",
               POLICY_LBL[run->policy], run->mac_type);
        if (run->policy == POLICY_DENY) {
            printf("        - The MAC policy that should block this syscall\n");
            printf("          is NOT loaded or NOT applied to this process.\n");
            printf("        - Load the relevant policy and re-run.\n");
        } else {
            printf("        - The MAC policy is blocking calls that should\n");
            printf("          be permitted. Check policy correctness.\n");
        }
        printf("      Results from this run are NOT VALID for overhead analysis.\n");
    }

    printf("\n  Mean     : %.2f ns\n",  run->stats.mean_ns);
    printf("  Median   : %.2f ns\n",    run->stats.median_ns);
    printf("  Std Dev  : %.2f ns\n",    run->stats.stddev_ns);
    printf("  Min/Max  : %.2f / %.2f ns\n", run->stats.min_ns, run->stats.max_ns);
    printf("  P95/P99  : %.2f / %.2f ns\n", run->stats.p95_ns, run->stats.p99_ns);
    printf("+--------------------------------------------------------------+\n");
}

void report_print_summary(bench_run_t **runs, int n_runs) {
    if (!runs || n_runs <= 0) return;

    // Cache baseline means indexed by [category][mode][policy]
    double base[3][2][2] = {{{0}}};
    for (int r = 0; r < n_runs; r++) {
        bench_run_t *run = runs[r];
        if (run && strcmp(run->mac_type, "baseline") == 0)
            base[run->category][run->mode][run->policy] = run->stats.mean_ns;
    }

    printf("\n%-32s %-10s %-12s %-8s %10s %10s %10s %8s\n",
           "Label", "MAC", "Mode", "Policy", "Mean(ns)", "Median(ns)", "Overhead", "Valid%");
    printf("%-32s %-10s %-12s %-8s %10s %10s %10s %8s\n",
           "--------------------------------", "----------", "------------",
           "--------", "----------", "----------", "----------", "--------");

    for (int r = 0; r < n_runs; r++) {
        bench_run_t *run = runs[r];
        if (!run) continue;

        char overhead[16] = "baseline";
        double b = base[run->category][run->mode][run->policy];
        if (b > 0.0 && strcmp(run->mac_type, "baseline") != 0) {
            double pct = (run->stats.mean_ns - b) / b * 100.0;
            snprintf(overhead, sizeof(overhead), "%+.1f%%", pct);
        }

        double valid_pct = 100.0 * (double)run->stats.expected_outcomes
                           / (double)run->iterations;

        printf("%-32s %-10s %-12s %-8s %10.1f %10.1f %10s %7.1f%%\n",
               run->label, run->mac_type,
               MODE_LBL[run->mode], POLICY_LBL[run->policy],
               run->stats.mean_ns, run->stats.median_ns, overhead, valid_pct);
    }

    printf("\nOverhead = (mean_MAC - mean_baseline) / mean_baseline * 100\n");
    printf("Valid%% = iterations with expected policy outcome / total iterations\n");
    printf("         Low Valid%% means the MAC policy did not behave as expected.\n");
}
