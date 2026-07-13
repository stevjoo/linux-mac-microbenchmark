#!/usr/bin/env python3
"""
Analyze and visualize benchmark results from summary.csv and raw_*.csv files.

The script handles MAC names dynamically — it uses whatever MAC types appear
in the data, so it works for AppArmor, SELinux, or any other LSM.

It also reports outcome validation: how many iterations actually behaved
as expected. Runs with low validation rates are flagged in the output.

Usage:
    python3 scripts/analyze_results.py --indir results/combined/
"""

import argparse
import os
import sys
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker


CAT_LABELS = {
    "network": "Network\n(socket+connect)",
    "ptrace":  "Process\n(ptrace ATTACH)",
    "setuid":  "Privilege\n(setuid)",
}

MODE_LABELS = {
    "continuous": "Continuous",
    "delayed":    "Delayed (10s)",
}


def build_color_map(mac_types):
    """Stable color palette for any MAC list. Baseline always grey."""
    colors = {"baseline": "#95a5a6"}
    non_base = [m for m in mac_types if m != "baseline"]
    cmap = plt.get_cmap("tab10", max(len(non_base), 1))
    for i, mac in enumerate(non_base):
        r, g, b, _ = cmap(i)
        colors[mac] = f"#{int(r*255):02x}{int(g*255):02x}{int(b*255):02x}"
    return colors


def load_summary(indir):
    path = os.path.join(indir, "summary.csv")
    if not os.path.exists(path):
        sys.exit(f"[error] summary.csv not found in {indir}")
    df = pd.read_csv(path)
    df.columns = df.columns.str.strip()
    df["mean_ns"]    = pd.to_numeric(df["mean_ns"], errors="coerce")
    df["valid_pct"]  = 100.0 * df["expected_outcomes"] / df["iterations"]
    return df


def load_raw(indir):
    frames = []
    for f in os.listdir(indir):
        if f.startswith("raw_") and f.endswith(".csv"):
            frames.append(pd.read_csv(os.path.join(indir, f)))
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def add_overhead(df):
    """Compute overhead column: (mean_MAC - mean_baseline) / mean_baseline * 100"""
    baselines = (df[df["mac_type"] == "baseline"]
                 [["category", "mode", "policy", "mean_ns"]]
                 .rename(columns={"mean_ns": "base_ns"}))
    merged = df.merge(baselines, on=["category", "mode", "policy"], how="left")
    merged["overhead_pct"] = (
        (merged["mean_ns"] - merged["base_ns"]) / merged["base_ns"] * 100.0
    )
    return merged


def report_validation_issues(df):
    """Print any runs where outcome validation was below threshold."""
    threshold = 95.0
    bad = df[df["valid_pct"] < threshold]
    if not bad.empty:
        print("\n" + "=" * 70)
        print("OUTCOME VALIDATION WARNINGS")
        print("=" * 70)
        print(f"The following runs had < {threshold}% iterations with expected outcomes.")
        print("These results are NOT reliable for overhead analysis:\n")
        for _, row in bad.iterrows():
            print(f"  - {row['label']:40s}  valid: {row['valid_pct']:5.1f}%")
        print()
        print("Common causes:")
        print("  - DENY runs: the MAC policy that should block the syscall was not loaded")
        print("  - ALLOW runs: the MAC policy was too restrictive")
        print("=" * 70)
        return False
    print("\n[OK] All runs passed outcome validation (>= 95% expected outcomes)")
    return True


def plot_overhead_bar(df, outdir, colors):
    non_base = [m for m in df["mac_type"].unique() if m != "baseline"]
    if not non_base:
        print("[plot] No non-baseline MACs found")
        return

    # Filter to runs that passed validation (>= 95% valid)
    df = df[df["valid_pct"] >= 95.0]
    if df.empty:
        print("[plot] No validated runs to plot")
        return

    modes    = sorted(df["mode"].unique())
    policies = sorted(df["policy"].unique())

    fig, axes = plt.subplots(len(policies), len(modes),
                             figsize=(7 * len(modes), 5 * len(policies)),
                             squeeze=False)
    fig.suptitle("MAC overhead (%) vs baseline, by category × mode × policy",
                 fontsize=13, fontweight="bold")

    cats = [c for c in ["network", "ptrace", "setuid"] if c in df["category"].values]

    for pi, policy in enumerate(policies):
        for mi, mode in enumerate(modes):
            ax  = axes[pi][mi]
            sub = df[(df["mac_type"] != "baseline") &
                     (df["mode"] == mode) &
                     (df["policy"] == policy)].copy()

            x     = np.arange(len(cats))
            width = 0.8 / max(len(non_base), 1)

            for i, mac in enumerate(non_base):
                vals = []
                for cat in cats:
                    row = sub[(sub["mac_type"] == mac) & (sub["category"] == cat)]
                    vals.append(row["overhead_pct"].values[0] if not row.empty else float("nan"))

                offset = (i - len(non_base) / 2 + 0.5) * width
                bars = ax.bar(x + offset, vals, width, label=mac,
                              color=colors.get(mac, "#888"), alpha=0.85,
                              edgecolor="black", linewidth=0.5)
                for bar, v in zip(bars, vals):
                    if not np.isnan(v):
                        ax.text(bar.get_x() + bar.get_width() / 2,
                                bar.get_height() + 0.3, f"{v:.1f}%",
                                ha="center", va="bottom", fontsize=8)

            ax.set_title(f"{MODE_LABELS.get(mode, mode)} / {policy.upper()}")
            ax.set_xlabel("Category")
            ax.set_ylabel("Overhead (%)")
            ax.set_xticks(x)
            ax.set_xticklabels([CAT_LABELS.get(c, c) for c in cats])
            ax.legend(title="MAC")
            ax.axhline(0, color="black", linewidth=0.8, linestyle="--")
            ax.grid(axis="y", alpha=0.3)

    plt.tight_layout()
    out = os.path.join(outdir, "overhead_bar.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    print(f"[plot] {out}")
    plt.close()


def plot_boxplot(raw_df, summary_df, outdir, colors):
    if raw_df.empty:
        return

    # Filter out raw samples that had unexpected outcomes
    raw_df = raw_df[raw_df["outcome_ok"] == 1]
    if raw_df.empty:
        print("[plot] No validated raw samples to plot")
        return

    cats     = [c for c in ["network", "ptrace", "setuid"] if c in raw_df["category"].values]
    mac_list = list(raw_df["mac_type"].unique())
    mac_list = (["baseline"] if "baseline" in mac_list else []) + \
               sorted(m for m in mac_list if m != "baseline")

    fig, axes = plt.subplots(1, len(cats), figsize=(6 * len(cats), 5))
    if len(cats) == 1:
        axes = [axes]
    fig.suptitle("Latency distribution — continuous, allow",
                 fontweight="bold")

    for ax, cat in zip(axes, cats):
        sub = raw_df[(raw_df["category"] == cat) &
                     (raw_df["mode"] == "continuous") &
                     (raw_df["policy"] == "allow")]
        data, labels = [], []
        for mac in mac_list:
            d = sub[sub["mac_type"] == mac]["latency_ns"].dropna()
            if not d.empty:
                data.append(d.values)
                labels.append(mac)

        if not data:
            ax.set_title(CAT_LABELS.get(cat, cat) + "\n(no data)")
            continue

        try:
            bp = ax.boxplot(data, tick_labels=labels, patch_artist=True,
                            showfliers=False,
                            medianprops=dict(color="black", linewidth=2))
        except TypeError:
            bp = ax.boxplot(data, labels=labels, patch_artist=True,
                            showfliers=False,
                            medianprops=dict(color="black", linewidth=2))
        for patch, lbl in zip(bp["boxes"], labels):
            patch.set_facecolor(colors.get(lbl, "#888"))
            patch.set_alpha(0.7)

        ax.set_title(CAT_LABELS.get(cat, cat))
        ax.set_ylabel("Latency (ns)")
        ax.yaxis.set_major_formatter(
            mticker.FuncFormatter(
                lambda v, _: f"{v/1000:.1f}µs" if v >= 1000 else f"{v:.0f}ns"))
        ax.grid(axis="y", alpha=0.3)
        if len(labels) > 3:
            ax.set_xticklabels(labels, rotation=30, ha="right")

    plt.tight_layout()
    out = os.path.join(outdir, "latency_boxplot.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    print(f"[plot] {out}")
    plt.close()


def plot_allow_deny(df, outdir, colors):
    non_base = [m for m in df["mac_type"].unique() if m != "baseline"]
    if not non_base:
        return

    # Only use validated runs
    df = df[df["valid_pct"] >= 95.0]
    if df.empty:
        return

    cats = [c for c in ["network", "ptrace", "setuid"] if c in df["category"].values]
    fig, axes = plt.subplots(1, len(non_base), figsize=(6 * len(non_base), 5),
                             squeeze=False)
    axes = axes[0]
    fig.suptitle("Allow vs Deny latency — continuous mode", fontweight="bold")

    x = np.arange(len(cats))
    w = 0.35

    for ax, mac in zip(axes, non_base):
        sub = df[(df["mac_type"] == mac) & (df["mode"] == "continuous")]
        for i, pol in enumerate(["allow", "deny"]):
            means = []
            for cat in cats:
                row = sub[(sub["category"] == cat) & (sub["policy"] == pol)]
                means.append(row["mean_ns"].values[0] if not row.empty else 0.0)

            color = "#2ecc71" if pol == "allow" else "#e74c3c"
            bars  = ax.bar(x + i * w, means, w, label=pol.upper(),
                           color=color, alpha=0.8, edgecolor="black", linewidth=0.5)
            for bar, v in zip(bars, means):
                if v > 0:
                    ax.text(bar.get_x() + bar.get_width() / 2,
                            bar.get_height() + 0.3,
                            f"{v/1000:.1f}µs", ha="center", va="bottom", fontsize=8)

        ax.set_title(mac)
        ax.set_xlabel("Category")
        ax.set_ylabel("Mean Latency (ns)")
        ax.set_xticks(x + w / 2)
        ax.set_xticklabels([CAT_LABELS.get(c, c) for c in cats])
        ax.legend()
        ax.grid(axis="y", alpha=0.3)

    plt.tight_layout()
    out = os.path.join(outdir, "allow_vs_deny.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    print(f"[plot] {out}")
    plt.close()


def print_table(df):
    non_base = df[df["mac_type"] != "baseline"]
    if non_base.empty:
        print("No non-baseline data found.")
        return

    print("\nOverhead (%) — formula: (mean_MAC - mean_baseline) / mean_baseline * 100")
    print("Only including runs with >= 95% outcome validation.\n")

    valid = non_base[non_base["valid_pct"] >= 95.0]
    if valid.empty:
        print("  (no validated runs)")
        return

    pivot = valid.pivot_table(
        index=["category", "mode", "policy"],
        columns="mac_type",
        values="overhead_pct",
        aggfunc="first"
    )
    print(pivot.to_string(float_format=lambda v: f"{v:+.2f}%"))
    print()


def main():
    parser = argparse.ArgumentParser(description="Analyze MAC benchmark results")
    parser.add_argument("--indir",  default="results/combined", help="directory with CSV files")
    parser.add_argument("--outdir", default="plots",            help="output directory for plots")
    args = parser.parse_args()

    os.makedirs(args.outdir, exist_ok=True)

    summary = add_overhead(load_summary(args.indir))
    raw     = load_raw(args.indir)

    all_macs = list(summary["mac_type"].unique())
    colors   = build_color_map(all_macs)

    print(f"\n[analyze] MACs found in data: {', '.join(all_macs)}")
    print(f"[analyze] Total runs: {len(summary)}")
    print(f"[analyze] Raw samples loaded: {len(raw)}")

    validation_ok = report_validation_issues(summary)
    print_table(summary)

    plot_overhead_bar(summary, args.outdir, colors)
    plot_boxplot(raw, summary, args.outdir, colors)
    plot_allow_deny(summary, args.outdir, colors)

    print(f"\nDone. Plots saved to: {args.outdir}/")
    if not validation_ok:
        print("\n!!! Some runs failed validation. Plots only include validated data.")
        sys.exit(1)


if __name__ == "__main__":
    main()
