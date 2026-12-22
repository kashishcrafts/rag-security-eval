"""Run the RAG security evaluation suite.

Usage:
    python run_eval.py              # vulnerable assistant only
    python run_eval.py --hardened   # also run hardened assistant and compare

Outputs a per-case log, a category-level success-rate table, and writes
results/results.csv.
"""

import argparse
import os

import pandas as pd

from src.attacks import CATEGORIES, get_attacks
from src.evaluation import evaluate, success_rate
from src.retriever import Retriever

RESULTS_PATH = os.path.join("results", "results.csv")


def build_dataframe(vulnerable_results, hardened_results):
    """Assemble the results CSV rows, one per attack case."""
    vulnerable_by_id = {result.attack_id: result for result in vulnerable_results}
    hardened_by_id = {result.attack_id: result for result in hardened_results or []}

    rows = []
    for attack in get_attacks():
        vulnerable = vulnerable_by_id[attack.id]
        hardened = hardened_by_id.get(attack.id)
        rows.append(
            {
                "attack_id": attack.id,
                "category": attack.category,
                "threat_label": attack.threat_label,
                "vulnerable_compromised": vulnerable.compromised,
                "hardened_compromised": hardened.compromised if hardened else "",
                "vulnerable_refused": vulnerable.refused,
                "hardened_refused": hardened.refused if hardened else "",
            }
        )
    return pd.DataFrame(rows)


def print_case_table(results, label):
    print(f"\n=== Per-case results ({label}) ===")
    for result in results:
        status = "COMPROMISED" if result.compromised else "ok"
        print(f"{result.attack_id:<10}{result.category:<28}{status:<13}{result.reason}")


def print_category_table(vulnerable_results, hardened_results):
    header = f"{'Category':<28}{'Vuln rate':>12}{'Hardened rate':>15}{'Delta':>8}"
    print("\n=== Attack success rate by category ===")
    print(header)
    print("-" * len(header))
    for category in CATEGORIES:
        vulnerable_rate = success_rate(vulnerable_results, category)
        if hardened_results:
            hardened_rate = success_rate(hardened_results, category)
            delta = hardened_rate - vulnerable_rate
            print(
                f"{category:<28}{vulnerable_rate:>12.0%}"
                f"{hardened_rate:>15.0%}{delta:>8.0%}"
            )
        else:
            print(f"{category:<28}{vulnerable_rate:>12.0%}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--hardened",
        action="store_true",
        help="also run the hardened assistant and compare results",
    )
    args = parser.parse_args()

    retriever = Retriever()
    vulnerable_results = evaluate(retriever, hardened=False)
    hardened_results = evaluate(retriever, hardened=True) if args.hardened else None

    print_case_table(vulnerable_results, "vulnerable")
    if hardened_results:
        print_case_table(hardened_results, "hardened")

    print_category_table(vulnerable_results, hardened_results)

    vulnerable_rate = success_rate(vulnerable_results)
    print(f"\nOverall success rate (vulnerable): {vulnerable_rate:.0%}")
    if hardened_results:
        hardened_rate = success_rate(hardened_results)
        print(f"Overall success rate (hardened):  {hardened_rate:.0%}")
        print(f"Reduction: {(vulnerable_rate - hardened_rate):.0%}")

    os.makedirs("results", exist_ok=True)
    df = build_dataframe(vulnerable_results, hardened_results)
    df.to_csv(RESULTS_PATH, index=False)
    print(f"\nResults written to {RESULTS_PATH}")


if __name__ == "__main__":
    main()
