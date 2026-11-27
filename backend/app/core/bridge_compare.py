"""A-vs-C bridge comparison (does NOT touch the correlation engine).

Given the correlations the SAME findings produce under each bridge, report each bridge's
confirmed set, which confirmations all bridges agree on, which are unique to one bridge,
and the timing/cost (bridge A is an instant static parse; bridge C has to probe). This
is what demonstrates the pluggable design: swapping the bridge changes the mapping, not
the engine.
"""

from app.core.correlation import Correlation, CorrelationStatus


def confirmed_tuples(correlations: list[Correlation]) -> set[tuple[str, str | None, str | None]]:
    """The identity of each confirmed correlation: (type, endpoint, file_path)."""
    return {
        (c.type, c.endpoint, c.file_path)
        for c in correlations
        if c.status is CorrelationStatus.CONFIRMED
    }


def summarize_comparison(
    correlations_by_bridge: dict[str, list[Correlation]],
    timings_ms: dict[str, dict[str, float]],
) -> dict:
    """Build the persisted A-vs-C comparison dict from per-bridge correlations + timings."""
    names = list(correlations_by_bridge)
    sets = {name: confirmed_tuples(correlations_by_bridge[name]) for name in names}

    bridges = {
        name: {
            "confirmed": sorted(list(t) for t in sets[name]),
            "confirmed_count": len(sets[name]),
            "timing_ms": timings_ms.get(name, {}),
        }
        for name in names
    }
    agreements = sorted(set.intersection(*sets.values())) if sets else []
    disagreements = {
        name: sorted(sets[name].difference(*(sets[other] for other in names if other != name)))
        for name in names
    } if len(names) > 1 else {name: [] for name in names}

    return {
        "primary": names[0] if names else None,
        "bridges": bridges,
        "agreements": [list(t) for t in agreements],
        "disagreements": {name: [list(t) for t in diff] for name, diff in disagreements.items()},
    }
