
import json
from pathlib import Path


def load_network(file_path):
    """Load the network configuration from a JSON file."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Network file not found: {path}")

    with open(path, "r", encoding="utf-8") as file:
        data = json.load(file)

    if "network" not in data:
        raise ValueError("Missing 'network' section.")

    if "mitigations" not in data:
        raise ValueError("Missing 'mitigations' section.")

    return data


def print_mitigation_summary(data):
    """Display the available security mitigations."""

    mitigations = data["mitigations"]

    print("\n===== MITIGATION SUMMARY =====")
    print("Total mitigations:", len(mitigations))

    for mitigation in mitigations:
        print(
            mitigation["id"],
            "|",
            mitigation["name"],
            "| Cost:",
            mitigation["cost"]
        )

    print("\nTotal mitigation cost:", data["total_mitigation_cost"])


def calculate_budgets(data):
    """Calculate the 30% and 60% mitigation budgets."""

    total_cost = data["total_mitigation_cost"]

    budget_30 = total_cost * 0.30
    budget_60 = total_cost * 0.60

    print("\n===== MITIGATION BUDGETS =====")
    print(f"30% budget: {budget_30:.2f}")
    print(f"60% budget: {budget_60:.2f}")

    return budget_30, budget_60


import csv


def load_attack_risks(file_path):
    """Load attack path risk results from Task 4."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Risk report not found: {path}")

    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        risks = list(reader)

    if not risks:
        raise ValueError("The attack risk report is empty.")

    print("\n===== ATTACK RISK SUMMARY =====")

    for risk in risks:
        print(
            risk["goal_id"],
            "| Target:", risk["target_host"],
            "| Risk:", risk["risk_score_100"],
            "| MTAO:", risk["mtao_hours"], "hours"
        )

    return risks

def evaluate_path(path, selected_mitigations):
    """Check whether selected mitigations block an attack path."""

    path_text = path["path"]
    goal_id = path["goal_id"]

    blocked_by = []

    for mitigation in selected_mitigations:
        mitigation_id = mitigation["id"]

        # Mitigations affecting the G1 path to H20
        if goal_id == "G1":
            if mitigation_id == "M01" and "H01" in path_text:
                blocked_by.append("M01")

            elif mitigation_id == "M06" and "H17" in path_text:
                blocked_by.append("M06")

            elif mitigation_id == "M09" and "H20" in path_text:
                blocked_by.append("M09")

            elif mitigation_id == "M12" and "H20" in path_text:
                blocked_by.append("M12")

        # Mitigations affecting the G2 path to H13
        elif goal_id == "G2":
            if mitigation_id == "M07" and "H13" in path_text:
                blocked_by.append("M07")

    return blocked_by



def calculate_residual_risks(attack_risks, mitigations):
    edr_enabled = any(
        mitigation["id"] == "M14"
        for mitigation in mitigations
    )

    results = []

    for path in attack_risks:
        blocked_by = evaluate_path(path, mitigations)

        initial_risk = float(path["risk_score_100"])
        initial_mtao = float(path["mtao_hours"])

        if blocked_by:
            residual_risk = 0
            residual_mtao = ""
            status = "BLOCKED"
            path_survives = "No"

        elif edr_enabled:
            exploit_count = (
                path["assumptions"].count("exploit:")
                + path["assumptions"].count("privilege_escalation:")
            )

            reduction_factor = 0.5 ** exploit_count
            residual_risk = initial_risk * reduction_factor
            residual_mtao = initial_mtao * 2
            status = "REDUCED_BY_EDR"
            path_survives = "Yes"

        else:
            residual_risk = initial_risk
            residual_mtao = initial_mtao
            status = "ACTIVE"
            path_survives = "Yes"

        results.append({
            "goal_id": path["goal_id"],
            "target_host": path["target_host"],
            "path": path["path"],
            "initial_risk": initial_risk,
            "residual_risk": round(residual_risk, 2),
            "initial_mtao_hours": initial_mtao,
            "residual_mtao_hours": (
                round(residual_mtao, 2)
                if residual_mtao != ""
                else ""
            ),
            "status": status,
            "path_survives": path_survives,
            "blocked_by": ";".join(blocked_by)
        })

    return results

def calculate_total_residual_risk(attack_risks, mitigations):
    """Calculate the sum of residual risks for all modeled paths."""

    results = calculate_residual_risks(
        attack_risks,
        mitigations
    )

    total_risk = sum(
        result["residual_risk"]
        for result in results
    )

    return round(total_risk, 2)


def greedy_selection(attack_risks, mitigations, budget):
    """Select mitigations using risk reduction per unit of cost."""

    selected = []
    remaining = list(mitigations)
    spent = 0

    current_risk = calculate_total_residual_risk(
        attack_risks,
        selected
    )

    while remaining:
        best_mitigation = None
        best_ratio = 0
        best_new_risk = current_risk

        for mitigation in remaining:
            cost = mitigation["cost"]

            if spent + cost > budget:
                continue

            test_selection = selected + [mitigation]

            new_risk = calculate_total_residual_risk(
                attack_risks,
                test_selection
            )

            risk_reduction = current_risk - new_risk

            if risk_reduction <= 0:
                continue

            ratio = risk_reduction / cost

            if ratio > best_ratio:
                best_ratio = ratio
                best_mitigation = mitigation
                best_new_risk = new_risk

        if best_mitigation is None:
            break

        selected.append(best_mitigation)
        remaining.remove(best_mitigation)

        spent += best_mitigation["cost"]
        current_risk = best_new_risk

    return selected, spent, current_risk


def exact_selection(attack_risks, mitigations, budget):
    """Find the optimal mitigation subset by exhaustive search."""

    best_selection = []
    best_cost = 0

    best_risk = calculate_total_residual_risk(
        attack_risks,
        []
    )

    number_of_mitigations = len(mitigations)

    # Examine every possible subset of mitigations.
    for mask in range(1 << number_of_mitigations):
        selection = []
        total_cost = 0

        for index in range(number_of_mitigations):
            if mask & (1 << index):
                mitigation = mitigations[index]
                selection.append(mitigation)
                total_cost += mitigation["cost"]

        if total_cost > budget:
            continue

        residual_risk = calculate_total_residual_risk(
            attack_risks,
            selection
        )

        # Minimize risk; use lower cost to break ties.
        if (
            residual_risk < best_risk
            or (
                residual_risk == best_risk
                and total_cost < best_cost
            )
        ):
            best_selection = selection
            best_cost = total_cost
            best_risk = residual_risk

    return best_selection, best_cost, best_risk


def compare_optimization_methods(attack_risks, mitigations, budget, budget_name):
    """Compare Greedy and Exact optimization results."""

    print(f"\n===== {budget_name} BUDGET =====")

    greedy, greedy_cost, greedy_risk = greedy_selection(
        attack_risks,
        mitigations,
        budget
    )

    exact, exact_cost, exact_risk = exact_selection(
        attack_risks,
        mitigations,
        budget
    )

    print("\n--- GREEDY ---")
    print("Selected mitigations:", [m["id"] for m in greedy])
    print("Total cost:", greedy_cost)
    print("Residual risk:", greedy_risk)

    print("\n--- EXACT ---")
    print("Selected mitigations:", [m["id"] for m in exact])
    print("Total cost:", exact_cost)
    print("Residual risk:", exact_risk)


    return {
        "budget": budget_name,
        "greedy_selection": [m["id"] for m in greedy],
        "greedy_cost": greedy_cost,
        "greedy_risk": greedy_risk,
        "exact_selection": [m["id"] for m in exact],
        "exact_cost": exact_cost,
        "exact_risk": exact_risk
    }


def export_optimization_results(results, output_file):
    """Export optimization results to CSV."""

    import csv

    with open(
        output_file,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:
        fieldnames = [
            "budget",
            "method",
            "selected_mitigations",
            "total_cost",
            "residual_risk"
        ]

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for result in results:
            for method in ["greedy", "exact"]:
                writer.writerow({
                    "budget": result["budget"],
                    "method": method,
                    "selected_mitigations": ";".join(
                        result[f"{method}_selection"]
                    ),
                    "total_cost": result[f"{method}_cost"],
                    "residual_risk": result[f"{method}_risk"]
                })

    print("\nOptimization results saved:", output_file)


def export_path_details(attack_risks, mitigations, optimization_results, output_file):
    rows = []

    for optimization in optimization_results:
        for method in ["greedy", "exact"]:
            selected_ids = optimization[f"{method}_selection"]

            selected_mitigations = [
                mitigation
                for mitigation in mitigations
                if mitigation["id"] in selected_ids
            ]

            path_results = calculate_residual_risks(
                attack_risks,
                selected_mitigations
            )

            for result in path_results:
                rows.append({
                    "budget": optimization["budget"],
                    "method": method,
                    "selected_mitigations": ";".join(selected_ids),
                    "goal_id": result["goal_id"],
                    "target_host": result["target_host"],
                    "path": result["path"],
                    "initial_risk": result["initial_risk"],
                    "residual_risk": result["residual_risk"],
                    "initial_mtao_hours": result["initial_mtao_hours"],
                    "residual_mtao_hours": result["residual_mtao_hours"],
                    "path_survives": result["path_survives"],
                    "status": result["status"],
                    "blocked_by": result["blocked_by"]
                })

    if not rows:
        raise ValueError("No path details to export.")

    path = Path(output_file)
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"Detailed path results saved: {path}")

if __name__ == "__main__":
    network_data = load_network("data/network.json")
    print("Network configuration loaded successfully!")

    print_mitigation_summary(network_data)
    budget_30, budget_60 = calculate_budgets(network_data)
    attack_risks = load_attack_risks("output/attack_path_risks.csv")

    edr = [
        mitigation
        for mitigation in network_data["mitigations"]
        if mitigation["id"] == "M14"
    ]

    edr_test = calculate_residual_risks(attack_risks, edr)

    print("\n===== EDR TEST =====")
    
    for result in edr_test:
        print(
            f'{result["goal_id"]} | '
            f'Initial risk: {result["initial_risk"]} | '
            f'Residual risk: {result["residual_risk"]} | '
            f'Initial MTAO: {result["initial_mtao_hours"]} h | '
            f'Residual MTAO: {result["residual_mtao_hours"]} h | '
            f'Path survives: {result["path_survives"]} | '
            f'Status: {result["status"]}'
        )

    # Compare optimization methods with the 30% budget
    result_30 = compare_optimization_methods(
        attack_risks,
        network_data["mitigations"],
        budget_30,
        "30%"
    )

    # Compare optimization methods with the 60% budget
    result_60 = compare_optimization_methods(
        attack_risks,
        network_data["mitigations"],
        budget_60,
        "60%"
    )

    # Export optimization results
    export_optimization_results(
        [result_30, result_60],
        "output/mitigation_results.csv"
    )

    export_path_details(
        attack_risks,
        network_data["mitigations"],
        [result_30, result_60],
        "output/mitigation_path_details.csv"
    )


