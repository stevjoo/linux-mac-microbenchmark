#include "benchmark.h"

int compare_uint64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static double percentile_sorted(uint64_t *sorted, uint64_t n, double pct) {
    if (n == 0) return 0.0;
    double idx = (pct / 100.0) * (double)(n - 1);
    uint64_t lo = (uint64_t)idx;
    uint64_t hi = lo + 1;
    if (hi >= n) return (double)sorted[n - 1];
    double frac = idx - (double)lo;
    return (double)sorted[lo] * (1.0 - frac) + (double)sorted[hi] * frac;
}

// IQR outlier removal: bounds = [Q1 - 1.5*IQR, Q3 + 1.5*IQR]
// Chosen over z-score because syscall latency distributions are
// typically right-skewed, not Gaussian.
void bench_compute_stats(bench_run_t *run) {
    if (!run || !run->samples || run->iterations == 0) return;

    uint32_t n = run->iterations;

    // Count outcome validation results across all samples (before outlier removal)
    uint64_t expected_n = 0, unexpected_n = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (run->samples[i].outcome_ok) expected_n++;
        else unexpected_n++;
    }
    run->stats.expected_outcomes   = expected_n;
    run->stats.unexpected_outcomes = unexpected_n;

    uint64_t *tmp = malloc(n * sizeof(uint64_t));
    if (!tmp) return;
    for (uint32_t i = 0; i < n; i++) tmp[i] = run->samples[i].latency_ns;

    qsort(tmp, n, sizeof(uint64_t), compare_uint64);

    double q1  = percentile_sorted(tmp, n, 25.0);
    double q3  = percentile_sorted(tmp, n, 75.0);
    double iqr = q3 - q1;
    double lo  = q1 - 1.5 * iqr;
    double hi  = q3 + 1.5 * iqr;
    free(tmp);

    uint64_t *clean = malloc(n * sizeof(uint64_t));
    if (!clean) return;

    uint64_t valid_n = 0, outlier_n = 0;
    for (uint32_t i = 0; i < n; i++) {
        double v = (double)run->samples[i].latency_ns;
        // Only include samples that are both non-outlier AND had expected outcome
        if (v >= lo && v <= hi && run->samples[i].outcome_ok) {
            clean[valid_n++] = run->samples[i].latency_ns;
        } else if (v < lo || v > hi) {
            outlier_n++;
        }
    }

    run->stats.valid_samples    = valid_n;
    run->stats.outliers_removed = outlier_n;

    if (valid_n == 0) { free(clean); return; }

    qsort(clean, valid_n, sizeof(uint64_t), compare_uint64);

    double sum = 0.0;
    for (uint64_t i = 0; i < valid_n; i++) sum += (double)clean[i];
    double mean = sum / (double)valid_n;

    double var = 0.0;
    for (uint64_t i = 0; i < valid_n; i++) {
        double d = (double)clean[i] - mean;
        var += d * d;
    }

    run->stats.mean_ns   = mean;
    run->stats.stddev_ns = sqrt(var / (double)valid_n);
    run->stats.min_ns    = (double)clean[0];
    run->stats.max_ns    = (double)clean[valid_n - 1];
    run->stats.median_ns = percentile_sorted(clean, valid_n, 50.0);
    run->stats.p95_ns    = percentile_sorted(clean, valid_n, 95.0);
    run->stats.p99_ns    = percentile_sorted(clean, valid_n, 99.0);

    free(clean);
}
