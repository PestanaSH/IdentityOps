from app.detection.limits import check_deadline
from app.detection.registry import build_rules
from app.detection.rules.base import Rule
from app.detection.snapshot import DirectorySnapshot, FindingDraft


def run_rules(snapshot: DirectorySnapshot, rules: list[Rule] | None = None) -> list[FindingDraft]:
    """Evaluate every rule against a resolved snapshot. Pure: no I/O, deterministic for a fixed `now`."""
    drafts: list[FindingDraft] = []
    for rule in rules if rules is not None else build_rules():
        check_deadline()
        drafts.extend(rule.evaluate(snapshot))
    drafts.sort(key=lambda d: (-d.score, d.rule_id, d.object_label.lower()))
    return drafts
