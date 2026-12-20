#!/usr/bin/env python3
"""Parse every GitHub workflow and template YAML file with PyYAML."""
from pathlib import Path
import sys

import yaml

root = Path(__file__).resolve().parents[2]
files = sorted((root / ".github").rglob("*.yml")) + sorted((root / ".github").rglob("*.yaml"))
for path in files:
    with path.open("r", encoding="utf-8") as handle:
        yaml.safe_load(handle)
print(f"validated {len(files)} YAML files")
sys.exit(0)
