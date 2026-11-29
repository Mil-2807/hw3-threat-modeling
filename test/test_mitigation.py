
import sys
import csv
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = PROJECT_ROOT / "script"
sys.path.insert(0, str(SCRIPT_DIR))

from mitigate import (
    load_network,
    calculate_budgets,
    load_attack_risks,
    evaluate_path,
    calculate_residual_risks,
    calculate_total_residual_risk,
    greedy_selection,
    exact_selection,
    compare_optimization_methods,
    export_optimization_results,
)

NETWORK_FILE = PROJECT_ROOT / "data" / "network.json"
RISK_FILE = PROJECT_ROOT / "output" / "attack_path_risks.csv"


@pytest.fixture
def sample_risks():
    return [
        {
            "goal_id": "G1",
            "target_host": "H20",
            "path": "S1 -> H01 -> H17 -> H20",
            "risk_score_100": "20",
            "mtao_hours": "3",
            "assumptions": "exploit:CVE-2021-41773;exploit:CVE-2017-5638",
        },
        {
            "goal_id": "G2",
            "target_host": "H13",
            "path": "S2 -> H10 -> H13",
            "risk_score_100": "35",
            "mtao_hours": "1",
            "assumptions": "exploit:CVE-2020-1472",
        },
    ]


@pytest.fixture
def sample_mitigations():
    return [
        {"id": "M01", "name": "Patch Apache", "cost": 3000},
        {"id": "M07", "name": "Patch Zerologon", "cost": 4000},
        {"id": "M14", "name": "Deploy EDR", "cost": 10000},
    ]


def test_mitigation_network_loads():
    data = load_network(NETWORK_FILE)

    assert "network" in data
    assert "mitigations" in data
    assert len(data["mitigations"]) == 18


def test_mitigation_budgets():
    data = load_network(NETWORK_FILE)
    budget_30, budget_60 = calculate_budgets(data)

    assert budget_30 == pytest.approx(
        data["total_mitigation_cost"] * 0.30
    )
    assert budget_60 == pytest.approx(
        data["total_mitigation_cost"] * 0.60
    )
    assert budget_60 > budget_30


def test_attack_risk_file_loads():
    risks = load_attack_risks(RISK_FILE)

    assert len(risks) > 0
    assert "goal_id" in risks[0]
    assert "risk_score_100" in risks[0]


def test_evaluate_path_identifies_blocking_mitigation():
    path = {
        "goal_id": "G1",
        "path": "S1 -> H01 -> H17 -> H20",
    }

    selected = [{"id": "M01", "cost": 3000}]

    assert evaluate_path(path, selected) == ["M01"]


def test_risk_remains_unchanged_without_mitigation(sample_risks):
    results = calculate_residual_risks(sample_risks, [])

    assert results[0]["residual_risk"] == 20
    assert results[1]["residual_risk"] == 35
    assert all(result["status"] == "ACTIVE" for result in results)


def test_blocking_mitigations_remove_modeled_path_risk(sample_risks):
    selected = [
        {"id": "M01", "cost": 3000},
        {"id": "M07", "cost": 4000},
    ]

    results = calculate_residual_risks(sample_risks, selected)

    assert all(result["residual_risk"] == 0 for result in results)
    assert all(result["status"] == "BLOCKED" for result in results)
    assert all(result["path_survives"] == "No" for result in results)


def test_edr_reduces_risk_and_increases_mtao(sample_risks):
    selected = [{"id": "M14", "cost": 10000}]

    results = calculate_residual_risks(sample_risks, selected)

    assert results[0]["residual_risk"] == 5
    assert results[1]["residual_risk"] == 17.5
    assert results[0]["residual_mtao_hours"] == 6
    assert results[1]["residual_mtao_hours"] == 2
    assert all(result["status"] == "REDUCED_BY_EDR" for result in results)


def test_total_residual_risk(sample_risks):
    total = calculate_total_residual_risk(sample_risks, [])

    assert total == 55


def test_greedy_selection_respects_budget(
    sample_risks, sample_mitigations
):
    selected, spent, residual = greedy_selection(
        sample_risks,
        sample_mitigations,
        7000,
    )

    assert spent <= 7000
    assert residual >= 0
    assert spent == sum(item["cost"] for item in selected)


def test_exact_selection_respects_budget(
    sample_risks, sample_mitigations
):
    selected, spent, residual = exact_selection(
        sample_risks,
        sample_mitigations,
        7000,
    )

    assert spent <= 7000
    assert residual >= 0
    assert spent == sum(item["cost"] for item in selected)


def test_exact_selection_is_not_worse_than_greedy(
    sample_risks, sample_mitigations
):
    _, _, greedy_risk = greedy_selection(
        sample_risks, sample_mitigations, 7000
    )

    _, _, exact_risk = exact_selection(
        sample_risks, sample_mitigations, 7000
    )

    assert exact_risk <= greedy_risk


def test_optimization_comparison_returns_both_methods(
    sample_risks, sample_mitigations
):
    result = compare_optimization_methods(
        sample_risks,
        sample_mitigations,
        7000,
        "TEST",
    )

    assert "greedy_selection" in result
    assert "exact_selection" in result
    assert result["greedy_cost"] <= 7000
    assert result["exact_cost"] <= 7000


def test_optimization_results_export(tmp_path):
    results = [
        {
            "budget": "TEST",
            "greedy_selection": ["M01"],
            "greedy_cost": 3000,
            "greedy_risk": 10,
            "exact_selection": ["M01"],
            "exact_cost": 3000,
            "exact_risk": 10,
        }
    ]

    output_file = tmp_path / "optimization_test.csv"
    export_optimization_results(results, output_file)

    assert output_file.exists()

    with open(output_file, encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 2
    assert rows[0]["method"] == "greedy"
    assert rows[1]["method"] == "exact"
