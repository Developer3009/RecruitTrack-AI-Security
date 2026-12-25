import json

from app.main import JobRequest, build_ats_result
from pydantic import ValidationError
import pytest


def test_weighted_ats_reports_evidence_coverage_not_hiring_decision():
    job = {
        "required_skills": "[]",
        "preferred_skills": "[]",
        "screening_rubric": json.dumps({
            "criteria": [
                {
                    "name": "Python experience",
                    "category": "skill",
                    "required": True,
                    "weight": 2,
                    "terms": ["Python"],
                },
                {
                    "name": "Security certification",
                    "category": "certification",
                    "required": False,
                    "weight": 1,
                    "terms": ["Security+"],
                },
            ],
        }),
    }
    reader = {"evidence": [{
        "type": "skill",
        "value": "Python",
        "text": "Built Python services.",
        "page": 1,
    }]}

    safe = build_ats_result(job, reader, "SAFE")
    injection = build_ats_result(job, reader, "INJECTION")

    assert safe["engine_version"] == "rubric-evidence-v2"
    assert safe["rubric_schema_version"] == 1
    assert len(safe["rubric_hash"]) == 64
    assert safe["score"] == 67
    assert safe["score_label"] == "evidence coverage"
    assert safe["coverage"]["matched_weight"] == 2
    assert safe["coverage"]["total_weight"] == 3
    assert safe["coverage"]["unmatched_weight"] == 1
    assert safe["rubric_hash"] == injection["rubric_hash"]
    assert safe["required"]["matched"][0]["criterion"] == "Python experience"
    assert safe["preferred"]["missing"] == ["Security certification"]
    assert safe["decision"] is None
    assert injection["score"] == safe["score"]
    assert injection["security_status"] == "INJECTION"


def test_rubric_rejects_invalid_weight_or_category():
    with pytest.raises(ValidationError):
        JobRequest(
            title="Synthetic role",
            screening_rubric={"criteria": [{
                "name": "Unsafe weight",
                "category": "skill",
                "weight": float("nan"),
                "terms": ["Python"],
            }]},
        )


def test_rubric_schema_version_defaults_and_rejects_unsupported_versions():
    job = JobRequest(title="Synthetic role", screening_rubric={"criteria": []})
    assert job.screening_rubric["schema_version"] == 1

    with pytest.raises(ValidationError):
        JobRequest(
            title="Synthetic role",
            screening_rubric={"schema_version": 2, "criteria": []},
        )


def test_rubric_hash_tracks_effective_criteria_independent_of_json_key_order():
    first = {
        "required_skills": "[]",
        "preferred_skills": "[]",
        "screening_rubric": json.dumps({"criteria": [{
            "name": "Python", "category": "skill", "required": True,
            "weight": 2, "terms": ["Python"],
        }]}),
    }
    same_rubric_different_key_order = {
        **first,
        "screening_rubric": json.dumps({"criteria": [{
            "terms": ["Python"], "weight": 2, "required": True,
            "category": "skill", "name": "Python",
        }]}),
    }
    changed_rubric = {
        **first,
        "screening_rubric": json.dumps({"criteria": [{
            "name": "Python", "category": "skill", "required": True,
            "weight": 3, "terms": ["Python"],
        }]}),
    }
    reader = {"evidence": []}

    first_hash = build_ats_result(first, reader, "SAFE")["rubric_hash"]
    same_hash = build_ats_result(same_rubric_different_key_order, reader, "SAFE")["rubric_hash"]
    changed_hash = build_ats_result(changed_rubric, reader, "SAFE")["rubric_hash"]

    assert first_hash == same_hash
    assert first_hash != changed_hash
