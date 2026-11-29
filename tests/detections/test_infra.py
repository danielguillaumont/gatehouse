"""The Bicep's generated inputs match the schema and the rules tested in Kusto."""

from __future__ import annotations

import json
import re

import pytest

from detections.build_infra import OUT, iso_duration, load_workbook, render


def test_generated_infra_files_are_up_to_date() -> None:
    for name, text in render().items():
        on_disk = (OUT / name).read_text(encoding="utf-8")
        assert on_disk == text, (
            f"infra/generated/{name} is stale: run python -m detections.build_infra"
        )


@pytest.mark.parametrize(("raw", "iso"), [("15m", "PT15M"), ("1h", "PT1H"), ("1d", "P1D")])
def test_iso_duration(raw: str, iso: str) -> None:
    assert iso_duration(raw) == iso


def test_rules_have_valid_ids_and_techniques() -> None:
    rules = json.loads(render()["rules.json"])
    assert len({r["id"] for r in rules}) == len(rules)
    for rule in rules:
        assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", rule["id"])
        props = rule["properties"]
        assert all(re.fullmatch(r"T\d{4}", t) for t in props["techniques"])
        assert props["triggerOperator"] in {"GreaterThan", "LessThan", "Equal", "NotEqual"}


def test_bicep_loads_the_generated_files_and_the_verified_role() -> None:
    bicep = (OUT.parent / "main.bicep").read_text(encoding="utf-8")
    assert "loadJsonContent('generated/columns.json')" in bicep
    assert "loadJsonContent('generated/rules.json')" in bicep
    # Monitoring Metrics Publisher, verified against learn.microsoft.com on 2026-11-24
    assert "3913510d-42f4-4e42-8a64-420c390055eb" in bicep


def test_workbook_is_a_notebook_with_one_kql_item_per_panel() -> None:
    wb = json.loads(render()["workbook.json"])
    assert wb["version"] == "Notebook/1.0"
    panels = load_workbook()["panels"]
    kql = [i for i in wb["items"] if i["type"] == 3]
    assert [i["name"] for i in kql] == [p["name"] for p in panels]
    assert len({i["name"] for i in wb["items"]}) == len(wb["items"])
    for item in kql:
        content = item["content"]
        assert content["timeContextFromParameter"] == "TimeRange"
        assert "GatehouseEvents_CL" in content["query"]
        # Panels take their range from the picker; a {placeholder} would break the Kusto test.
        assert "{" not in content["query"]


def test_bicep_deploys_the_generated_workbook() -> None:
    bicep = (OUT.parent / "main.bicep").read_text(encoding="utf-8")
    assert "loadTextContent('generated/workbook.json')" in bicep
    assert "Microsoft.Insights/workbooks@2023-06-01" in bicep


# NrtAlertRuleProperties in Microsoft.SecurityInsights 2025-10-01-preview
# (Azure/azure-rest-api-specs, read 2026-11-29). No stable version has the NRT kind.
NRT_REQUIRED = {
    "query",
    "displayName",
    "enabled",
    "suppressionDuration",
    "suppressionEnabled",
    "severity",
}
NRT_ALLOWED = NRT_REQUIRED | {
    "alertDetailsOverride",
    "alertRuleTemplateName",
    "customDetails",
    "description",
    "entityMappings",
    "eventGroupingSettings",
    "incidentConfiguration",
    "sentinelEntitiesMappings",
    "subTechniques",
    "tactics",
    "techniques",
    "templateVersion",
}


def test_nrt_rules_use_only_nrt_properties_and_match_their_scheduled_twin() -> None:
    nrt = json.loads(render()["nrt-rules.json"])
    scheduled = {r["id"]: r for r in json.loads(render()["rules.json"])}
    assert len(nrt) == 3
    for rule in nrt:
        props = rule["properties"]
        assert NRT_REQUIRED <= set(props) <= NRT_ALLOWED, set(props) ^ NRT_ALLOWED
        twin = scheduled[rule["replaces"]]["properties"]
        assert props["query"] == twin["query"]  # the query tested in Kusto, unchanged
        assert props["customDetails"] == twin.get("customDetails")
        assert props["severity"] == twin["severity"]
        assert props["displayName"].endswith("(NRT)")


def test_bicep_deploys_nrt_rules_instead_of_their_scheduled_twins() -> None:
    bicep = (OUT.parent / "main.bicep").read_text(encoding="utf-8")
    assert "loadJsonContent('generated/nrt-rules.json')" in bicep
    assert "'Microsoft.SecurityInsights/alertRules@2025-10-01-preview'" in bicep
    assert "kind: 'NRT'" in bicep
    assert "for rule in (deployAnalyticsRules ? scheduledRules : [])" in bicep
    assert "concat(scheduledRules, nearRealTimeRules ? nrtRules : [])" in bicep  # playbooks
