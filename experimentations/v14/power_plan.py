"""Emit the exact prospective project-count calculation for V14."""

from __future__ import annotations

import argparse
import json

from vulnchain.eval import exact_sign_test_power, minimum_non_tied_projects


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--win-probability", type=float, default=0.8)
    parser.add_argument("--power", type=float, default=0.8)
    parser.add_argument("--alpha", type=float, default=0.05)
    args = parser.parse_args()

    count = minimum_non_tied_projects(
        win_probability=args.win_probability,
        target_power=args.power,
        alpha=args.alpha,
        alternative="two-sided",
    )
    achieved = exact_sign_test_power(
        count,
        win_probability=args.win_probability,
        alpha=args.alpha,
        alternative="two-sided",
    )
    print(
        json.dumps(
            {
                "alternative": "two-sided",
                "alpha": args.alpha,
                "target_power": args.power,
                "conditional_win_probability": args.win_probability,
                "minimum_non_tied_projects": count,
                "achieved_power": achieved,
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
