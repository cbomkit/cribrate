"""Snapshot the selected CPython's hashlib declarations for the static analyzer."""

import hashlib
import inspect
import sys
from pathlib import Path


def snapshot(version, directory):
    # Bind the artifact to a final release, including the patch level.
    actual = ".".join(map(str, sys.version_info[:3]))
    if sys.implementation.name != "cpython" or sys.version_info.releaselevel != "final" or actual != version:
        sys.exit(f"expected CPython {version}, found {sys.implementation.name} {sys.version}")

    # hashlib installs native constructors dynamically. Include qualified functions
    # even when an older release omits them from __all__, such as scrypt.
    declarations = []
    for name, function in sorted(vars(hashlib).items()):
        if name.startswith("_") or not callable(function):
            continue
        try:
            signature = inspect.signature(function)
        except (TypeError, ValueError) as error:
            sys.exit(f"cannot inspect hashlib.{name}: {error}")
        declarations.append(f"def {name}{signature}: ...\n")

    # The release metadata and sorted stub together identify the measured API.
    (directory / "PKG-INFO").write_text(f"Name: CPython\nVersion: {actual}\n", encoding="utf-8")
    (directory / "hashlib.pyi").write_text("".join(declarations), encoding="utf-8")


if __name__ == "__main__":
    snapshot(sys.argv[1], Path(sys.argv[2]))
