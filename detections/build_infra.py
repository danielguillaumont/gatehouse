"""Generate the JSON that ``infra/main.bicep`` loads, from the repo's single sources:

* ``detections/schema/GatehouseEvents_CL.json`` -> ``infra/generated/columns.json``
  (table columns and DCR stream columns);
* ``detections/workbook/workbook.yaml`` -> ``infra/generated/workbook.json`` (the
  Sentinel workbook);
* ``detections/rules/*.yaml`` -> ``infra/generated/rules.json`` (Sentinel scheduled
  analytics rules in the ``Microsoft.SecurityInsights/alertRules`` shape);
* the rules with an ``nrt`` block -> ``infra/generated/nrt-rules.json`` (their
  near-real-time twins, D-065).

Run ``uv run python -m detections.build_infra``. ``tests/detections/test_infra.py`` fails
if the generated files are stale, so the Bicep can't drift from the rules tested in Kusto.
"""

from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any, cast

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "detections" / "schema" / "GatehouseEvents_CL.json"
RULES = ROOT / "detections" / "rules"
WORKBOOK = ROOT / "detections" / "workbook" / "workbook.yaml"
OUT = ROOT / "infra" / "generated"

_OPERATORS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}
# Logs Ingestion stream declarations accept these types; tables accept them too.
_TYPES = {"string", "int", "long", "real", "boolean", "datetime", "dynamic"}


def iso_duration(value: str) -> str:
    """'15m' -> 'PT15M', '1h' -> 'PT1H', '1d' -> 'P1D' (KQL/Sentinel YAML to ISO 8601)."""
    m = re.fullmatch(r"(\d{1,4})([mhd])", value.strip())
    if m is None:
        raise ValueError(f"unsupported duration {value!r}")
    n, unit = m.groups()
    return f"P{n}D" if unit == "d" else f"PT{n}{unit.upper()}"


def columns() -> list[dict[str, str]]:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    out: list[dict[str, str]] = []
    for col in schema["columns"]:
        if col["type"] not in _TYPES:
            raise ValueError(f"column {col['name']}: type {col['type']} not ingestible")
        out.append({"name": col["name"], "type": col["type"]})
    return out


def rule_properties(rule: dict[str, Any]) -> dict[str, Any]:
    techniques = [str(t) for t in rule.get("relevantTechniques", [])]
    props: dict[str, Any] = {
        "displayName": rule["name"],
        "description": str(rule["description"]).strip(),
        "severity": rule["severity"],
        "enabled": True,
        "query": str(rule["query"]).strip(),
        "queryFrequency": iso_duration(rule["queryFrequency"]),
        "queryPeriod": iso_duration(rule["queryPeriod"]),
        "triggerOperator": _OPERATORS[rule["triggerOperator"]],
        "triggerThreshold": int(rule["triggerThreshold"]),
        "suppressionDuration": "PT1H",
        "suppressionEnabled": False,
        "tactics": list(rule.get("tactics", [])),
        "techniques": sorted({t.split(".")[0] for t in techniques}),
        "incidentConfiguration": {
            "createIncident": True,
            "groupingConfiguration": {
                "enabled": True,
                "reopenClosedIncident": False,
                "lookbackDuration": "PT5H",
                "matchingMethod": "AllEntities",
                "groupByEntities": [],
                "groupByAlertDetails": [],
                "groupByCustomDetails": [],
            },
        },
    }
    sub = sorted(t for t in techniques if "." in t)
    if sub:
        props["subTechniques"] = sub
    for key in ("entityMappings", "customDetails", "alertDetailsOverride"):
        if key in rule:
            props[key] = rule[key]
    if "eventGroupingSettings" in rule:
        props["eventGroupingSettings"] = rule["eventGroupingSettings"]
    return props


def rules() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path in sorted(RULES.glob("*.yaml")):
        rule = cast(dict[str, Any], yaml.safe_load(path.read_text(encoding="utf-8")))
        if rule.get("kind") != "Scheduled":
            raise ValueError(f"{path.name}: only Scheduled rules are supported")
        out.append({"id": rule["id"], "file": path.name, "properties": rule_properties(rule)})
    return out


# Scheduling fields NRT rules don't have: they run every minute over the events ingested
# in the previous minute, and every result is an alert (NrtAlertRuleProperties, D-065).
_SCHEDULED_ONLY = ("queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold")


def nrt_rules() -> list[dict[str, Any]]:
    """The near-real-time twins of the rules that declare ``nrt: {id: ...}``: the same
    query, details and incident settings, without the scheduling fields."""
    out: list[dict[str, Any]] = []
    for path in sorted(RULES.glob("*.yaml")):
        rule = cast(dict[str, Any], yaml.safe_load(path.read_text(encoding="utf-8")))
        nrt = rule.get("nrt")
        if nrt is None:
            continue
        props = rule_properties(rule)
        for key in _SCHEDULED_ONLY:
            del props[key]
        props["displayName"] = f"{rule['name']} (NRT)"
        out.append(
            {
                "id": str(cast(dict[str, Any], nrt)["id"]),
                "replaces": rule["id"],
                "file": path.name,
                "properties": props,
            }
        )
    return out


_VISUALIZATIONS = {"tiles", "timechart", "barchart", "table"}
_WORKSPACES = "microsoft.operationalinsights/workspaces"
# One fixed namespace so item ids are stable across builds (the generated file is diffed).
_WB_NAMESPACE = uuid.UUID("5d0f1d55-1b8e-4b8e-9a51-6a7a1f0c2a11")


def load_workbook() -> dict[str, Any]:
    return cast(dict[str, Any], yaml.safe_load(WORKBOOK.read_text(encoding="utf-8")))


def workbook() -> dict[str, Any]:
    """The Azure Monitor Workbooks "Notebook/1.0" document, the shape Azure-Sentinel's own
    workbooks use: a text item, a TimeRange parameter item, then one KqlItem per panel
    with timeContextFromParameter so each query gets the picker's range."""
    src = load_workbook()
    items: list[dict[str, Any]] = [
        {"type": 1, "content": {"json": str(src["description"]).strip()}, "name": "header"},
        {
            "type": 9,
            "content": {
                "version": "KqlParameterItem/1.0",
                "parameters": [
                    {
                        "id": str(uuid.uuid5(_WB_NAMESPACE, "TimeRange")),
                        "version": "KqlParameterItem/1.0",
                        "name": "TimeRange",
                        "label": "Time range",
                        "type": 4,
                        "isRequired": True,
                        "value": {"durationMs": int(src["default_range_ms"])},
                        "typeSettings": {
                            "selectableValues": [
                                {"durationMs": ms}
                                for ms in (3600000, 14400000, 86400000, 604800000, 2592000000)
                            ],
                            "allowCustom": True,
                        },
                    }
                ],
                "style": "pills",
                "queryType": 0,
                "resourceType": _WORKSPACES,
            },
            "name": "parameters",
        },
    ]
    for panel in cast(list[dict[str, Any]], src["panels"]):
        viz = str(panel["visualization"])
        if viz not in _VISUALIZATIONS:
            raise ValueError(f"workbook panel {panel['name']}: unknown visualization {viz}")
        content: dict[str, Any] = {
            "version": "KqlItem/1.0",
            "query": str(panel["query"]).strip(),
            "size": 4 if viz == "tiles" else 0,
            "title": panel["title"],
            "timeContext": {"durationMs": 0},
            "timeContextFromParameter": "TimeRange",
            "queryType": 0,
            "resourceType": _WORKSPACES,
            "visualization": viz,
        }
        if viz == "tiles":
            content["tileSettings"] = {
                "titleContent": {"columnMatch": "Metric"},
                "leftContent": {"columnMatch": "Value", "formatter": 12},
                "showBorder": False,
            }
        items.append({"type": 3, "content": content, "name": str(panel["name"])})
    return {
        "version": "Notebook/1.0",
        "items": items,
        "fallbackResourceIds": [],
        "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json",
    }


def render() -> dict[str, str]:
    return {
        "columns.json": json.dumps(columns(), indent=2) + "\n",
        "rules.json": json.dumps(rules(), indent=2, ensure_ascii=False) + "\n",
        "nrt-rules.json": json.dumps(nrt_rules(), indent=2, ensure_ascii=False) + "\n",
        "workbook.json": json.dumps(workbook(), indent=2, ensure_ascii=False) + "\n",
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in render().items():
        (OUT / name).write_text(text, encoding="utf-8", newline="\n")
        sys.stderr.write(f"wrote {OUT / name}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
