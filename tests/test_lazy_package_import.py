from __future__ import annotations

import subprocess
import sys


def test_parser_import_does_not_eagerly_load_jsonschema() -> None:
    code = "import sys; from vulnchain.parser import run_parser; print('jsonschema' in sys.modules)"
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert proc.stdout.strip() == "False"
