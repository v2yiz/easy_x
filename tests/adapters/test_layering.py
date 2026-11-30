"""Tests split from orig_adapters.py."""

import ast
import sys

from tests.adapters.support import (
    _ADAPTERS_ROOT,
    _ALLOWED_ADAPTER_STDLIB,
    _ALLOWED_EASY_X_PACKAGES,
)


def test_adapter_imports_respect_layering_and_stdlib_allowlist() -> None:
    violations: list[str] = []
    for path in sorted(_ADAPTERS_ROOT.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        allowed_stdlib = _ALLOWED_ADAPTER_STDLIB.get(path.name, frozenset())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module] if node.module and not node.level else []
            else:
                continue
            for module in modules:
                assert module is not None
                root = module.split(".")[0]
                if module == "easy_x" or module.startswith("easy_x."):
                    parts = module.split(".")
                    package = parts[1] if len(parts) > 1 else ""
                    if package not in _ALLOWED_EASY_X_PACKAGES:
                        violations.append(f"{path.name}: imports {module}")
                elif root in {"subprocess", "urllib"} and root not in allowed_stdlib:
                    violations.append(f"{path.name}: imports {root}")
                elif root not in sys.stdlib_module_names:
                    violations.append(f"{path.name}: third-party import {module}")
    assert violations == []
