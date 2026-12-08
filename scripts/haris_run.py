"""Run Haris straight from the plugin folder, with no installation step."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from haris.cli import main  # noqa: E402

sys.exit(main())
