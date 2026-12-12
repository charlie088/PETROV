"""Run PETROV end to end: make the alerts, group them into stories, score them, open the dashboard.

    python main.py                       # new random day (standard level), then open the dashboard
    python main.py --level nightmare     # harder day
    python main.py --seed 42             # repeat an exact day
    python main.py --reuse               # keep the current alerts.csv, just regroup + rescore
    python main.py --no-dashboard        # run the pipeline only
"""
import argparse
import subprocess
import sys
from pathlib import Path

import group
import make_data
import scorer

HERE = Path(__file__).parent


def main():
    parser = argparse.ArgumentParser(description="Run the PETROV pipeline and dashboard.")
    parser.add_argument("--level", choices=make_data.LEVELS, default="standard")
    parser.add_argument("--seed", type=int, default=None, help="repeat an exact day")
    parser.add_argument("--reuse", action="store_true", help="don't generate new alerts; use the existing alerts.csv")
    parser.add_argument("--keep-decisions", action="store_true",
                        help="keep decisions.csv when generating a new day (its story numbers won't match)")
    parser.add_argument("--no-dashboard", action="store_true", help="don't launch the Streamlit dashboard")
    args = parser.parse_args()

    if args.reuse and not make_data.ALERTS_FILE.exists():
        sys.exit("--reuse given but alerts.csv doesn't exist yet. Run without --reuse first.")

    print("1/3  Making alerts")
    if args.reuse:
        print(f"     Reusing existing {make_data.ALERTS_FILE.name}")
    else:
        make_data.generate(args.level, args.seed)
        # Old decisions refer to story numbers from a different day, so they'd be wrong now
        if not args.keep_decisions and scorer.DECISIONS_FILE.exists():
            scorer.DECISIONS_FILE.unlink()
            print("     Cleared decisions.csv from the previous day")

    print("2/3  Grouping alerts into stories")
    group.group_alerts()

    print("3/3  Scoring stories")
    scorer.score_groups()

    if args.no_dashboard:
        return
    print("\nOpening the dashboard (Ctrl+C to stop)...")
    try:
        subprocess.run([sys.executable, "-m", "streamlit", "run", str(HERE / "app.py")], cwd=HERE)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
