from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.registry import RULE_CLASSES
from app.models import DetectionRule
from app.models.base import utcnow


def sync_rules(db: Session) -> None:
    """Upsert the rule catalogue from code. Code is the source of truth for rule logic and versions."""
    existing = {r.rule_id: r for r in db.scalars(select(DetectionRule))}
    for cls in RULE_CLASSES:
        row = existing.get(cls.rule_id)
        if row is not None and row.version == cls.version and row.parameters == dict(cls.default_parameters):
            continue  # unchanged: do not take row locks on global rows during tenant ingestion
        row = row or DetectionRule(rule_id=cls.rule_id)
        row.version = cls.version
        row.name = cls.name
        row.category = cls.category
        row.default_severity = cls.default_severity
        row.description = cls.description
        row.rationale = cls.rationale
        row.parameters = dict(cls.default_parameters)
        row.updated_at = utcnow()
        db.add(row)
    db.flush()
