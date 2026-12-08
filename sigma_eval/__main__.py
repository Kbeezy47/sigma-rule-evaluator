"""Allow running the evaluator with `python -m sigma_eval`."""

import sys

from sigma_eval.cli import main

if __name__ == "__main__":
    sys.exit(main())
