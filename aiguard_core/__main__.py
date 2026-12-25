"""python -m aiguard_core FILE [FILE ...]: check AI gateway, IAM, GPO or firewall exports against the rule table."""
import argparse
import os
import sys

from . import config_check


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aiguard_core", description="Check configuration exports against AI Guard's rules.")
    ap.add_argument("files", nargs="+")
    args = ap.parse_args(argv)
    worst = 0
    for path in args.files:
        print(f"\n{os.path.basename(path)}")
        try:
            with open(path, "rb") as f:
                res = config_check.check(os.path.basename(path), f.read())
        except (OSError, config_check.IntakeError) as e:
            print(f"  REFUSED  {e}")
            worst = max(worst, 2)
            continue
        print(f"  type {res['config_type']}, sha256 {res['sha256'][:16]}...")
        for r in res["rules"]:
            print(f"  {r['status']:<12}{r['severity']:<10}{r['title']} (expected {r['expected']}, got {r['actual']})")
        for control, status in res["controls"].items():
            print(f"  => {control}: {status}")
        if any(r["status"] == "FAIL" for r in res["rules"]):
            worst = max(worst, 1)
    return worst                                   # 0 clean, 1 a rule failed, 2 a file was refused


if __name__ == "__main__":
    sys.exit(main())
