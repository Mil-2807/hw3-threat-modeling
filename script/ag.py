
import json
import networkx as nx
import matplotlib.pyplot as plt
from pathlib import Path
import time


def load_network(file_path):
    """Load the ACME network configuration."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Network file not found: {file_path}"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if "network" not in data:
        raise ValueError("Missing 'network' section in JSON")

    return data


def print_network_summary(data):
    """Display a summary of the network."""

    network = data["network"]

    print("Network loaded successfully!")
    print("Hosts:", len(network["hosts"]))
    print("Data flows:", len(network["data_flows"]))
    print("Trust relations:", len(network["trust_relations"]))

    print("\nSecurity goals:")

    for goal in data["goals"]:
        print(
            goal["id"],
            "| Host:", goal["host"],
            "| Privilege:", goal["privilege"],
            "| Property:", goal["property"]
        )


def build_attack_graph(network):
    """Build a directed graph from network flows and trust relations."""

    graph = nx.MultiDiGraph()

    # Add all hosts as graph nodes.
    for host in network["hosts"]:
        graph.add_node(
            host["id"],
            name=host["name"],
            zone=host["zone"],
            criticality=host.get("criticality", 1)
        )

    # Add external entities used by network data flows.
    for flow in network["data_flows"]:
        source = flow.get("src")
        destination = flow.get("dst")

        if source and source not in graph:
            graph.add_node(
                source,
                name=source,
                node_type="external"
            )

        if destination and destination not in graph:
            graph.add_node(
                destination,
                name=destination,
                node_type="external"
            )

    # Add network data flows.
    for flow in network["data_flows"]:
        source = flow.get("src")
        destination = flow.get("dst")

        if source in graph and destination in graph:
            graph.add_edge(
                source,
                destination,
                edge_type="data_flow",
                label=flow.get("protocol", "unknown"),
                precondition="Network flow permitted"
            )

    # Add trusted relationships.
    for relation in network["trust_relations"]:
        source = relation.get("from_host")
        destination = relation.get("to_host")

        if source in graph and destination in graph:
            graph.add_edge(
                source,
                destination,
                edge_type="trust",
                label=relation.get("type", "unknown"),
                precondition=relation.get(
                    "requires",
                    "Compromise of source host"
                ),
                privilege=relation.get("grants", "unknown")
            )

    return graph

def add_attacker_scenarios(graph, scenarios):
    """Add attacker entry points to the graph."""

    for scenario in scenarios:
        scenario_id = scenario["id"]
        entry_host = scenario.get("entry_host")

        if entry_host:
            graph.add_node(
                scenario_id,
                name=scenario["name"],
                node_type="attacker"
            )

            graph.add_edge(
                scenario_id,
                entry_host,
                edge_type="initial_access",
                label="Phished insider",
                precondition="Successful phishing",
                postcondition=(
                    f"Attacker obtains {scenario['initial_privilege']} "
                    f"privilege on {entry_host}"
                )
            )

        else:
            graph.add_node(
                scenario_id,
                name=scenario["name"],
                node_type="attacker"
            )

            graph.add_edge(
                scenario_id,
                "internet",
                edge_type="initial_access",
                label="External entry",
                precondition="No initial privilege",
                postcondition="Attacker is positioned on the Internet"
            )

    return graph

def add_initial_privileges(graph, scenarios):
    """Record the attacker's initial privilege state."""

    for scenario in scenarios:
        scenario_id = scenario["id"]
        entry_host = scenario.get("entry_host")

        if entry_host:
            graph.nodes[entry_host]["available_privileges"] = [
                scenario["initial_privilege"]
            ]

    return graph

def add_vulnerabilities(graph, network):
    """Attach vulnerability information to each host node."""

    for host in network["hosts"]:
        host_id = host["id"]

        vulnerabilities = host.get("vulnerabilities", [])

        graph.nodes[host_id]["vulnerabilities"] = [
            vulnerability.get("cve", "Unknown")
            for vulnerability in vulnerabilities
        ]

        graph.nodes[host_id]["vulnerability_count"] = len(
            vulnerabilities
        )

    return graph


def add_privilege_conditions(graph, network):
    """Add privilege preconditions and postconditions to trust edges."""

    for relation in network["trust_relations"]:
        source = relation["from_host"]
        destination = relation["to_host"]

        if graph.has_edge(source, destination):

            for edge_key, edge in graph[source][destination].items():

                if edge.get("edge_type") != "trust":
                    continue

                required = relation.get("requires", "user")

                if required in ("root on source", "user on source"):
                    required = required.replace(" on source", "")

                granted = relation.get("grants", "user")

                edge["precondition"] = (
                    f"Attacker must have {required} privilege on {source}"
                )

                edge["postcondition"] = (
                    f"Attacker obtains {granted} privileges on {destination}"
                )

                edge["trust_id"] = relation.get("id", "Unknown")

    return graph

def check_goal_privilege(graph, goal):
    """Check whether a host has the privilege required by a goal."""

    host_id = goal["host"]
    required = goal["privilege"]

    if host_id not in graph:
        return False

    host = graph.nodes[host_id]

    available = host.get("available_privileges", [])

    return required in available

def build_attack_state_graph(network):
    """Create states for each host and its possible privilege levels."""

    state_graph = nx.DiGraph()

    for host in network["hosts"]:
        host_id = host["id"]

        state_graph.add_node(
            (host_id, "user"),
            host=host_id,
            privilege="user"
        )

        state_graph.add_node(
            (host_id, "root"),
            host=host_id,
            privilege="root"
        )

    return state_graph


def add_trust_transitions(state_graph, network):
    """Add only trust transitions supported by services and firewall rules."""

    hosts = {
        host["id"]: host
        for host in network["hosts"]
    }

    firewall_rules = network.get("firewall_rules", [])

    expected_services = {
        "ssh-key": {"ssh"},
        "backup-agent-credentials": {"postgres"},
        "ci-deploy-key": {"http", "https", "ssh"},
        "runner-token": {"https"},
        "cached-domain-admin-credentials": {
            "ldap", "smb", "netlogon"
        },
        "domain-admin": {
            "smb", "ldap", "netlogon", "ssh", "rdp"
        },
        "db-credentials-in-config": {"mysql"}
    }

    for relation in network["trust_relations"]:
        source = relation["from_host"]
        destination = relation["to_host"]
        trust_type = relation["type"]

        if source not in hosts or destination not in hosts:
            continue

        required = relation.get("requires", "user")
        granted = relation.get("grants", "user")

        required = required.replace(" on source", "")

        source_zone = hosts[source]["zone"]
        destination_zone = hosts[destination]["zone"]

        allowed_services = expected_services.get(
            trust_type, set()
        )

        compatible = False

        for service in hosts[destination].get("services", []):
            service_name = service.get("name", "").lower()
            port = service.get("port", 0)

            if service_name not in allowed_services or port <= 0:
                continue

            for rule in firewall_rules:
                if (
                    rule.get("action") == "allow"
                    and rule.get("src_zone") == source_zone
                    and rule.get("dst_zone") == destination_zone
                    and rule.get("src_host") in ("*", source)
                    and rule.get("dst_host") in ("*", destination)
                    and port in rule.get("ports", [])
                ):
                    compatible = True
                    break

            if compatible:
                break

        if not compatible:
            continue

        state_graph.add_edge(
            (source, required),
            (destination, granted),
            trust_id=relation["id"],
            transition_type="trust",
            precondition=f"{required} privilege on {source}",
            postcondition=f"{granted} privilege on {destination}"
        )

    return state_graph


def add_attacker_entry_points(state_graph, scenarios):
    """Connect attacker scenarios to their initial states."""

    for scenario in scenarios:
        scenario_id = scenario["id"]
        entry_host = scenario.get("entry_host")

        state_graph.add_node(
            scenario_id,
            node_type="attacker",
            name=scenario["name"]
        )

        if entry_host:
            privilege = scenario["initial_privilege"]

            state_graph.add_edge(
                scenario_id,
                (entry_host, privilege),
                transition_type="initial_access",
                precondition="Successful phishing"
            )

    return state_graph


def add_external_firewall_entries(state_graph, network, scenarios):
    """Add Internet entry points only for declared, allowed services."""

    hosts = {
        host["id"]: host
        for host in network["hosts"]
    }

    firewall_rules = network.get("firewall_rules", [])

    for scenario in scenarios:
        if scenario.get("entry_zone") != "internet":
            continue

        scenario_id = scenario["id"]

        for rule in firewall_rules:
            if (
                rule.get("src_zone") != "internet"
                or rule.get("action") != "allow"
                or rule.get("dst_host") == "*"
            ):
                continue

            destination = rule["dst_host"]

            if destination not in hosts:
                continue

            allowed_ports = set(rule.get("ports", []))

            exposed_services = [
                service
                for service in hosts[destination].get("services", [])
                if service.get("port", 0) in allowed_ports
                and service.get("port", 0) > 0
            ]

            if not exposed_services:
                continue

            ports = sorted({
                service["port"]
                for service in exposed_services
            })

            state_graph.add_node(
                (destination, "none"),
                host=destination,
                privilege="none"
            )

            state_graph.add_edge(
                scenario_id,
                (destination, "none"),
                transition_type="network_access",
                ports=ports,
                precondition="Internet access permitted by firewall",
                postcondition="Network access to an exposed service"
            )

    return state_graph

def add_exploit_transitions(state_graph):
    """Add documented exploit transitions with explicit conditions."""

    state_graph.add_edge(
        ("H01", "none"),
        ("H01", "user"),
        transition_type="exploit",
        cve="CVE-2021-41773",
        precondition=(
            "Apache 2.4.49; CGI enabled; "
            "directory access restrictions insufficient"
        ),
        postcondition="Remote code execution as www-data"
    )

    state_graph.add_edge(
        ("H01", "user"),
        ("H17", "user"),
        transition_type="exploit",
        cve="CVE-2017-5638",
        precondition=(
            "H01 compromised; firewall permits H01 to H17 "
            "on port 8080; vulnerable Struts endpoint reachable"
        ),
        postcondition="Remote code execution as tomcat"
    )

    state_graph.add_edge(
        ("H20", "user"),
        ("H20", "root"),
        transition_type="privilege_escalation",
        cve="CVE-2016-5195",
        precondition=(
            "Local user access on H20; "
            "vulnerable Linux kernel 3.13"
        ),
        postcondition="Local privilege escalation to root"
    )

    return state_graph

def add_zerologon_transition(state_graph):
    """Model conditional network access and Zerologon exploitation."""

    state_graph.add_node(
        ("H13", "none"),
        host="H13",
        privilege="none"
    )

    # H10 can reach H13 through the allowed corp-to-server SMB rule.
    state_graph.add_edge(
        ("H10", "user"),
        ("H13", "none"),
        transition_type="network_access",
        ports=[445],
        precondition="Corp-to-server firewall rule allows TCP 445"
    )

    # Conditional exploitation of CVE-2020-1472.
    state_graph.add_edge(
        ("H13", "none"),
        ("H13", "root"),
        transition_type="exploit",
        cve="CVE-2020-1472",
        precondition=(
            "Vulnerable, unpatched Netlogon service; "
            "MS-NRPC endpoint reachable"
        ),
        postcondition="Domain Administrator privileges obtained"
    )

    return state_graph


def find_attack_paths(state_graph, scenarios, goals):
    """Find and return all simple attack paths to security goals."""

    print("\n===== ATTACK PATHS =====")

    all_results = []

    for goal in goals:
        target = (goal["host"], goal["privilege"])

        print(
            f"\nGoal {goal['id']}: "
            f"{goal['host']} ({goal['privilege']})"
        )

        total_paths = 0

        for scenario in scenarios:
            source = scenario["id"]

            if (
                source in state_graph
                and target in state_graph
                and nx.has_path(state_graph, source, target)
            ):
                paths = list(
                    nx.all_simple_paths(
                        state_graph,
                        source,
                        target
                    )
                )

                for path in paths:
                    total_paths += 1

                    all_results.append({
                        "goal_id": goal["id"],
                        "target_host": goal["host"],
                        "target_privilege": goal["privilege"],
                        "scenario_id": source,
                        "path": path
                    })

                    print(f"Path {total_paths} from {source}:")
                    print(" -> ".join(str(node) for node in path))

        print("Total paths:", total_paths)

    return all_results


def calculate_path_risks(paths, state_graph, network):
    """Estimate MTAO, likelihood and business risk for each path."""

    # Explicit educational assumptions, not measured probabilities.
    transition_estimates = {
        "CVE-2021-41773": {"probability": 0.60, "time": 1.0},
        "CVE-2017-5638": {"probability": 0.60, "time": 1.0},
        "CVE-2016-5195": {"probability": 0.50, "time": 1.5},
        "CVE-2020-1472": {"probability": 0.70, "time": 1.0},
        "T9": {"probability": 0.80, "time": 0.25},
        "network_access": {"probability": 0.50, "time": 0.10},
    }

    host_criticality = {
        host["id"]: host.get("criticality", 1)
        for host in network["hosts"]
    }

    results = []

    for item in paths:
        path = item["path"]
        likelihood = 1.0
        mtao = 0.0
        assumptions = []
        transition_ids = []

        for source, destination in zip(path, path[1:]):
            edge_data = state_graph.get_edge_data(source, destination)

            if not edge_data:
                continue

            # DiGraph: edge_data is a single attribute dictionary.
            transition_type = edge_data.get("transition_type")
            cve = edge_data.get("cve")
            trust_id = edge_data.get("trust_id")
            ports = edge_data.get("ports", [])

            if cve:
                transition_ids.append(cve)
            elif trust_id:
                transition_ids.append(trust_id)
            elif transition_type:
                transition_ids.append(transition_type)

            estimate = None

            if cve:
                estimate = transition_estimates.get(cve)
            elif trust_id:
                estimate = transition_estimates.get(trust_id)
            elif transition_type == "network_access":
                if source == "S1":
                    estimate = {"probability": 0.95, "time": 0.10}
                else:
                    estimate = {"probability": 0.50, "time": 0.10}

            if estimate is None:
                # Initial access is assumed to be already achieved
                # in the attacker scenario.
                continue

            likelihood *= estimate["probability"]
            mtao += estimate["time"]

            assumptions.append(
                f"{transition_type}: p={estimate['probability']}, "
                f"time={estimate['time']}h"
            )

        target_host = item["target_host"]
        impact = host_criticality.get(target_host, 1)
        risk = likelihood * (impact / 5) * 100

        result = {
            "goal_id": item["goal_id"],
            "scenario_id": item["scenario_id"],
            "target_host": target_host,
            "target_privilege": item["target_privilege"],
            "path": " -> ".join(str(node) for node in path),
            "mtao_hours": round(mtao, 2),
            "likelihood_percent": round(likelihood * 100, 2),
            "business_impact_5": impact,
            "risk_score_100": round(risk, 2),
            "transitions": "; ".join(transition_ids),
            "ports": "; ".join(
                str(port)
                for port in sorted({
                    port
                    for source, destination in zip(path, path[1:])
                    for port in state_graph.get_edge_data(source, destination).get("ports", [])
                })
            ),
            "assumptions": "; ".join(assumptions),
        }

        results.append(result)

        print(
            f"\n{item['goal_id']} | MTAO: {result['mtao_hours']} h"
            f" | Likelihood: {result['likelihood_percent']}%"
            f" | Impact: {impact}/5"
            f" | Risk: {result['risk_score_100']}/100"
        )

    return results

def visualize_top_attack_paths(risk_results, output_file):
    """Visualize the highest-risk modeled attack paths."""

    if not risk_results:
        print("No attack paths available to visualize.")
        return

    top_paths = risk_results[:3]

    fig, axes = plt.subplots(
        len(top_paths), 1,
        figsize=(14, 4 * len(top_paths))
    )

    if len(top_paths) == 1:
        axes = [axes]

    for axis, result in zip(axes, top_paths):
        path_nodes = result["path"].split(" -> ")

        graph = nx.DiGraph()

        for index, node in enumerate(path_nodes):
            graph.add_node(index, label=node)

            if index > 0:
                graph.add_edge(index - 1, index)

        positions = {
            index: (index, 0)
            for index in range(len(path_nodes))
        }

        labels = {
            index: node
            for index, node in enumerate(path_nodes)
        }

        nx.draw(
            graph,
            positions,
            labels=labels,
            with_labels=True,
            node_size=2600,
            node_color="lightblue",
            font_size=8,
            arrows=True,
            ax=axis
        )

        axis.set_title(
            f"{result['goal_id']} | Risk: "
            f"{result['risk_score_100']}/100 | "
            f"MTAO: {result['mtao_hours']} h"
        )

    plt.tight_layout()
    plt.savefig(output_file, dpi=200, bbox_inches="tight")
    plt.close()

    print("Attack path visualization saved:", output_file)

if __name__ == "__main__":
    network_data = load_network("data/network.json")
    network = network_data["network"]

    print("\nAll data flows:")
    for flow in network["data_flows"]:
        print(
            flow["id"],
            "|",
            flow["src"],
            "->",
            flow["dst"],
            "|",
            flow["protocol"]
        )

    print_network_summary(network_data)

    print("\nAttacker scenarios:")
    for scenario in network_data.get("attacker_scenarios", []):
        print(scenario)

    attack_graph = build_attack_graph(network)

    attack_graph = add_attacker_scenarios(
        attack_graph,
        network_data["attacker_scenarios"]
    )

    attack_graph = add_initial_privileges(
        attack_graph,
        network_data["attacker_scenarios"]
    )

    print("\nInitial privilege state:")
    print("H10:", attack_graph.nodes["H10"].get("available_privileges", []))
    print("H20:", attack_graph.nodes["H20"].get("available_privileges", []))

    print("\nAttack graph created!")
    print("Nodes:", attack_graph.number_of_nodes())
    print("Edges:", attack_graph.number_of_edges())

    print("Data flow edges:", sum(
        1 for _, _, data in attack_graph.edges(data=True)
        if data["edge_type"] == "data_flow"
    ))

    print("Trust edges:", sum(
        1 for _, _, data in attack_graph.edges(data=True)
        if data["edge_type"] == "trust"
    ))

    attack_graph = add_vulnerabilities(attack_graph, network)

    print("\nVulnerability information added!")

    for host, attributes in attack_graph.nodes(data=True):
        if attributes.get("vulnerability_count", 0) > 0:
            print(
                host,
                "| Vulnerabilities:",
                attributes["vulnerability_count"],
                "| CVEs:",
                ", ".join(attributes["vulnerabilities"])
            )

    attack_graph = add_privilege_conditions(attack_graph, network)

    print("\nTrust transition conditions:")

    for source, destination, attributes in attack_graph.edges(data=True):
        if attributes.get("edge_type") == "trust":
            print(
                attributes.get("trust_id"),
                "|",
                source, "->", destination,
                "| PRE:",
                attributes["precondition"],
                "| POST:",
                attributes["postcondition"]
            )

    state_graph = build_attack_state_graph(network)

    print("\nAttack state graph created!")
    print("Privilege states:", state_graph.number_of_nodes())

    state_graph = add_trust_transitions(state_graph, network)

    print("Trust transitions:", sum(
        1 for _, _, data in state_graph.edges(data=True)
        if data["transition_type"] == "trust"
    ))

    print("\nTrust transitions details:")

    for source, destination, attributes in state_graph.edges(data=True):
        print(
            attributes["trust_id"],
            "|",
            source,
            "->",
            destination
        )   

    state_graph = add_attacker_entry_points(
        state_graph,
        network_data["attacker_scenarios"]
    )

    print("\nAttacker entry points:")

    for source, destination, attributes in state_graph.edges(data=True):
        if attributes.get("transition_type") == "initial_access":
            print(source, "->", destination) 

    state_graph = add_external_firewall_entries(
        state_graph,
        network,
        network_data["attacker_scenarios"]
    )

    print("\nInternet-accessible hosts:")

    for source, destination, attributes in state_graph.edges(data=True):
        if attributes.get("transition_type") == "network_access":
            print(
                destination[0],
                "| Ports:",
                attributes["ports"]
            )

    state_graph = add_exploit_transitions(state_graph)

    state_graph = add_zerologon_transition(state_graph)

    print("\nExploit transitions:")

    for source, destination, attributes in state_graph.edges(data=True):
        if attributes.get("transition_type") in ("exploit", "privilege_escalation"):
            print(
                attributes["cve"],
                "|",
                source,
                "->",
                destination,
                "|",
                attributes["postcondition"]
            )

    
    start_time = time.perf_counter()

    paths = find_attack_paths(
        state_graph,
        network_data["attacker_scenarios"],
        network_data["goals"]
    )

    computation_time = time.perf_counter() - start_time

    print(f"\nPath enumeration time: {computation_time:.6f} seconds")

    print("\n===== PATH RISK ANALYSIS =====")

    risk_results = calculate_path_risks(
        paths,
        state_graph,
        network
    )

    # Rank attack paths by descending risk.
    risk_results.sort(
        key=lambda item: item["risk_score_100"],
        reverse=True
    )

    print("\n===== RANKED ATTACK PATHS =====")

    for rank, result in enumerate(risk_results, start=1):
        result["rank"] = rank

        print(
            f"Rank {rank} | {result['goal_id']} | "
            f"Risk: {result['risk_score_100']}/100 | "
            f"MTAO: {result['mtao_hours']} h"
        )

    print("\n===== MAXIMUM RISK PER GOAL =====")

    for goal in network_data["goals"]:
        goal_paths = [
            result for result in risk_results
            if result["goal_id"] == goal["id"]
        ]

        if goal_paths:
            maximum = max(
                goal_paths,
                key=lambda item: item["risk_score_100"]
            )
            print(
                f"{goal['id']} | Maximum risk: "
                f"{maximum['risk_score_100']}/100"
            )
        else:
            print(f"{goal['id']} | No modeled attack path")


    import csv

    with open(
        "output/attack_path_risks.csv",
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:
        if risk_results:
            writer = csv.DictWriter(
                file,
                fieldnames=risk_results[0].keys()
            )
            writer.writeheader()
            writer.writerows(risk_results)

    print("\nRisk report saved: output/attack_path_risks.csv")
    
    visualize_top_attack_paths(
        risk_results,
        "output/top_attack_paths.png"
    )

