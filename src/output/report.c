#include "benchmark.h"

static const char *MODE_LBL[]   = { "Continuous", "Delayed (10s)" };
static const char *POLICY_LBL[] = { "ALLOW", "DENY" };
static const char *BENCH_LBL[]  = { "Network (socket+connect)",
                                     "Process (ptrace)",
                                     "Privilege (setuid)" };

void report_print_run(const bench_run_t *run) {
    if (!run) return;
    printf("\n+--------------------------------------------------------------+\n");
    printf("| %-60s |\n", run->label);
    printf("+--------------------------------------------------------------+\n");
    printf("  MAC      : %s\n", run->mac_type);
    printf("  Category : %s\n", BENCH_LBL[run->category]);
    printf("  Mode     : %s\n", MODE_LBL[run->mode]);
    printf("  Policy   : %s\n", POLICY_LBL[run->policy]);
    printf("  Kernel   : %s\n", run->kernel_ver);
    printf("  Time     : %s\n", run->timestamp);
    printf("  Iters    : %u  (valid: %lu  outliers: %lu)\n",
           run->iterations,
           (unsigned long)run->stats.valid_samples,
           (unsigned long)run->stats.outliers_removed);
    printf("  Mean     : %.2f ns\n",  run->stats.mean_ns);
    printf("  Median   : %.2f ns\n",  run->stats.median_ns);
    printf("  Std Dev  : %.2f ns\n",  run->stats.stddev_ns);
    printf("  Min/Max  : %.2f / %.2f ns\n", run->stats.min_ns, run->stats.max_ns);
    printf("  P95/P99  : %.2f / %.2f ns\n", run->stats.p95_ns, run->stats.p99_ns);
    printf("+--------------------------------------------------------------+\n");
}

void report_print_summary(bench_run_t **runs, int n_runs) {
    if (!runs || n_runs <= 0) return;

    // Cache baseline means indexed by [category][mode]
    double base[3][2] = {{0}};
    for (int r = 0; r < n_runs; r++) {
        bench_run_t *run = runs[r];
        if (run && strcmp(run->mac_type, "baseline") == 0 && run->policy == POLICY_ALLOW)
            base[run->category][run->mode] = run->stats.mean_ns;
    }

    printf("\n%-28s %-10s %-12s %-12s %10s %10s %10s\n",
           "Label", "MAC", "Mode", "Policy", "Mean(ns)", "Median(ns)", "Overhead");
    printf("%-28s %-10s %-12s %-12s %10s %10s %10s\n",
           "----------------------------", "----------", "------------",
           "------------", "----------", "----------", "----------");

    for (int r = 0; r < n_runs; r++) {
        bench_run_t *run = runs[r];
        if (!run) continue;

        char overhead[16] = "baseline";
        double b = base[run->category][run->mode];
        if (b > 0.0 && strcmp(run->mac_type, "baseline") != 0) {
            double pct = (run->stats.mean_ns - b) / b * 100.0;
            snprintf(overhead, sizeof(overhead), "%+.1f%%", pct);
        }

        printf("%-28s %-10s %-12s %-12s %10.1f %10.1f %10s\n",
               run->label, run->mac_type,
               MODE_LBL[run->mode], POLICY_LBL[run->policy],
               run->stats.mean_ns, run->stats.median_ns, overhead);
    }

    printf("\nOverhead = (mean_MAC - mean_baseline) / mean_baseline * 100\n");
}