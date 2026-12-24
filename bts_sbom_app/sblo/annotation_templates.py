"""Project annotation-template definitions - the Understand 1270 ``templates.py`` loader
reimplemented clean-room (R7 re-observation, found unmined).

The original reads the project directory's ``annotation_templates.json`` because the Python
API deliberately keeps its surface small - a coverage report legitimately needs the
definitions themselves (labels for empty columns, which fields are required). Our port keeps
the same contract: a list of dicts with id/name/body/offerOnIgnore and typed fields
(key/label/type/required); a missing or unreadable file reads as no templates - never an
error, the same way a deleted template's consumers fall back to observed fields.
AC: BSA-AC-1344.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List


def load(project_dir: str, filename: str = "annotation_templates.json") -> List[Dict[str, Any]]:
    """The project's template definitions. A missing or unreadable file reads as no
    templates (the original's honest fallback - annotation text is still consumed through
    the data, the definitions only label the columns)."""
    path = os.path.join(project_dir, filename)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    result: List[Dict[str, Any]] = []
    for tmpl in data.get("templates", []):
        fields = []
        for field in tmpl.get("fields", []):
            label = field.get("label", "")
            fields.append({
                "key": field.get("key", label) or label,
                "label": label,
                "type": field.get("type", "text"),
                "required": bool(field.get("required", False)),
            })
        result.append({
            "id": tmpl.get("id", ""),
            "name": tmpl.get("name", ""),
            "body": tmpl.get("body", ""),
            "offerOnIgnore": bool(tmpl.get("offerOnIgnore", False)),
            "fields": fields,
        })
    return result
