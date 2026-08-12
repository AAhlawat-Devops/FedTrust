"""
FedTrust command-line interface.

Usage:
    python -m fedtrust analyse <config.json>
    python -m fedtrust analyse <config.json> --output result.json
    python -m fedtrust list-rules
    python -m fedtrust evaluate <dataset_dir> <ground_truth.json>

The CLI is intentionally minimal: each command is one function. The
parser uses argparse from the standard library so there are no external
dependencies for the command-line interface itself.
"""

import argparse
import json
import sys
from pathlib import Path

from .engine import AnalysisEngine
from .models import Configuration
from .registry import registry


def cmd_analyse(args) -> int:
    """Analyse a single configuration file."""
    try:
        config = Configuration.from_file(args.input)
    except (FileNotFoundError, ValueError) as e:
        print(f"Error loading configuration: {e}", file=sys.stderr)
        return 2

    engine = AnalysisEngine()
    result = engine.analyse(config)

    output = json.dumps(result.to_dict(), indent=2)

    if args.output:
        Path(args.output).write_text(output)
        print(f"Wrote analysis to {args.output}")
        print(f"Total findings: {len(result.findings)}")
        for f in result.findings:
            print(f"  [{f.severity.value}] {f.rule_id}: {f.title}")
    else:
        print(output)

    return 0


def cmd_list_rules(args) -> int:
    """Print all registered detection rules."""
    rules = registry.all_rules()
    print(f"FedTrust has {len(rules)} registered detection rules:\n")
    print(f"{'ID':<7}  {'Type':<28}  {'Dimension':<22}  {'Severity':<9}  Title")
    print("-" * 110)
    for r in sorted(rules, key=lambda x: x["id"]):
        print(
            f"{r['id']:<7}  {r['config_type'].value:<28}  "
            f"{r['dimension'].value:<22}  {r['severity'].value:<9}  "
            f"{r['title']}"
        )
    return 0


def cmd_evaluate(args) -> int:
    """Run the evaluation harness against a dataset."""
    from .evaluation import run_evaluation

    return run_evaluation(args.dataset_dir, args.ground_truth, args.output)


def cmd_gui(args) -> int:
    """Launch the FedTrust desktop GUI."""
    from .gui import launch

    return launch()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fedtrust",
        description=(
            "FedTrust: Rule-based trust-gap detection for AWS-GCP "
            "federated identity configurations."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyse = sub.add_parser("analyse", help="Analyse one configuration file")
    p_analyse.add_argument("input", help="Path to the configuration JSON file")
    p_analyse.add_argument("-o", "--output", help="Write JSON output to this path")
    p_analyse.set_defaults(func=cmd_analyse)

    p_list = sub.add_parser("list-rules", help="List all registered rules")
    p_list.set_defaults(func=cmd_list_rules)

    p_eval = sub.add_parser("evaluate", help="Run the evaluation harness")
    p_eval.add_argument("dataset_dir", help="Directory containing test configurations")
    p_eval.add_argument("ground_truth", help="JSON file with ground-truth labels")
    p_eval.add_argument("-o", "--output", default="results/evaluation.json", help="Output path for results")
    p_eval.set_defaults(func=cmd_evaluate)

    p_gui = sub.add_parser("gui", help="Launch the desktop GUI")
    p_gui.set_defaults(func=cmd_gui)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
