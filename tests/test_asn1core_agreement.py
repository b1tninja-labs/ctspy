"""`certscan` and the sibling `asn1core` never both accept an input and return different values.

The measurement is `tools/compare_asn1core.py`, recorded in `docs/asn1core-agreement.md`. This test pins its
one serious class, DIFFER, at zero on the real certificates, the hand-built hazards and a small seeded mutation
corpus, in every asn1core reading mode. It does not say the two refuse the same inputs (they do not; that is
the strictness-gaps row) and it is not a recommendation to depend on asn1core. It skips when the sibling
checkout is not beside this one, so no gate here requires it.
"""

from __future__ import annotations

import importlib.util
import pathlib
import random
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "compare_asn1core.py"


def _load() -> object:
    if not (ROOT.parent / "asn1core").is_dir():
        pytest.skip("the sibling asn1core checkout is not present")
    spec = importlib.util.spec_from_file_location("compare_asn1core", TOOL)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["compare_asn1core"] = module
    try:
        spec.loader.exec_module(module)
    except ImportError:
        pytest.skip("asn1core could not be imported")
    return module


def test_certscan_and_asn1core_never_return_different_values() -> None:
    tool = _load()
    certs = [der for _, der in tool.real_certificates()]  # type: ignore[attr-defined]
    assert certs, "no real certificates found in tests/fixtures"
    inputs = list(certs)
    inputs += [der for _, der in tool.hazards()]  # type: ignore[attr-defined]
    inputs += tool.mutants(random.Random(20261202), certs, 300)  # type: ignore[attr-defined]
    differing: list[str] = []
    for data in inputs:
        ours = tool.ctspy_outcomes(data)  # type: ignore[attr-defined]
        for mode_name, mode in tool.MODES.items():  # type: ignore[attr-defined]
            theirs = tool.asn1_outcomes(data, mode)  # type: ignore[attr-defined]
            for index, (mine, other) in enumerate(zip(ours, theirs, strict=True)):
                klass, why = tool.classify(mine, other)  # type: ignore[attr-defined]
                if klass == "DIFFER":
                    differing.append(f"{tool.PAIRS[index]} [{mode_name}] {why}")  # type: ignore[attr-defined]
    assert not differing, differing[:5]
