"""
Control mapping: the smallest set of controls that covers the most framework requirements (greedy set cover).

This is written generically against whatever controls/frameworks/requirements
are passed in — it does not hardcode any control IDs or clause IDs, so it
keeps working if the seed data changes.
"""


def is_control_applicable(control: dict, asset: dict) -> bool:
    """Evaluate a control's applicability_rule against the current asset attributes."""
    rule = control["applicability_rule"]
    if rule == "always":
        return True
    if "=" in rule:
        field, expected = rule.split("=", 1)
        field = field.strip()
        expected = expected.strip().lower()
        actual = asset[field]
        actual_bool = bool(actual)
        expected_bool = expected == "true"
        return actual_bool == expected_bool
    # Unknown rule format: fail closed (not applicable) rather than guess.
    return False


def compute_minimum_control_set(asset: dict, applicable_controls: list, frameworks_requirements: dict):
    """
    asset: asset row/dict (used only indirectly; applicability already filtered by caller)
    applicable_controls: list of control dicts, each with:
        - id
        - mappings: list of (framework_id, clause_id, clause_text)
    frameworks_requirements: dict framework_id -> list of (clause_id, clause_text)
        representing ALL requirement clauses across ALL applicable frameworks

    Returns:
        {
          "selected_controls": [control_id, ...]  (in selection order),
          "coverage_percentage": float,
          "covered_requirements": [(framework_id, clause_id), ...],
          "uncovered_requirements": [(framework_id, clause_id, clause_text), ...],
          "total_requirements": int,
        }
    """
    # 1. Build the universe of all requirement clauses across applicable frameworks.
    universe = set()
    clause_text_lookup = {}
    for fw_id, reqs in frameworks_requirements.items():
        for clause_id, clause_text in reqs:
            key = (fw_id, clause_id)
            universe.add(key)
            clause_text_lookup[key] = clause_text

    # 2. Determine which clauses each control covers.
    control_coverage = {}
    for control in applicable_controls:
        covered = set()
        for fw_id, clause_id, _clause_text in control.get("mappings", []):
            key = (fw_id, clause_id)
            if key in universe:
                covered.add(key)
        control_coverage[control["id"]] = covered

    # 3. Greedy set cover.
    uncovered = set(universe)
    selected = []
    remaining_controls = dict(control_coverage)

    while uncovered:
        best_control_id, best_new_coverage = None, set()
        for control_id, covered in remaining_controls.items():
            new_coverage = covered & uncovered
            if len(new_coverage) > len(best_new_coverage):
                best_control_id, best_new_coverage = control_id, new_coverage

        if best_control_id is None or len(best_new_coverage) == 0:
            # No remaining control covers any uncovered requirement.
            break

        selected.append(best_control_id)
        uncovered -= best_new_coverage
        del remaining_controls[best_control_id]

    covered_requirements = universe - uncovered
    total = len(universe)
    coverage_percentage = round((len(covered_requirements) / total) * 100, 1) if total else 100.0

    uncovered_requirements = [
        (fw_id, clause_id, clause_text_lookup[(fw_id, clause_id)])
        for (fw_id, clause_id) in sorted(uncovered)
    ]

    return {
        "selected_controls": selected,
        "coverage_percentage": coverage_percentage,
        "covered_requirements": sorted(covered_requirements),
        "uncovered_requirements": uncovered_requirements,
        "total_requirements": total,
    }
