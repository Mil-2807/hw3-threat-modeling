
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = PROJECT_ROOT / "script"

sys.path.insert(0, str(SCRIPT_DIR))

from ag import (
    load_network,
    build_attack_graph,
    build_attack_state_graph,
    add_trust_transitions,
    add_attacker_entry_points,
    add_external_firewall_entries,
    add_exploit_transitions,
    add_zerologon_transition,
)

NETWORK_FILE = PROJECT_ROOT / "data" / "network.json"


def test_attack_graph_loads_network():
    data = load_network(NETWORK_FILE)
    assert isinstance(data, dict)
    assert "network" in data


def test_attack_graph_contains_expected_hosts():
    data = load_network(NETWORK_FILE)
    graph = build_attack_graph(data["network"])

    assert graph.number_of_nodes() == 30

    for host_id in ["H01", "H13", "H20", "H27"]:
        assert host_id in graph.nodes


def test_attack_graph_contains_external_entities():
    data = load_network(NETWORK_FILE)
    graph = build_attack_graph(data["network"])

    for external_id in ["ext-customer", "ext-partner", "ext-employee"]:
        assert external_id in graph.nodes


def test_attack_graph_contains_transitions():
    data = load_network(NETWORK_FILE)
    graph = build_attack_graph(data["network"])

    assert graph.number_of_edges() > 0


def test_attack_state_graph_creates_host_privilege_states():
    data = load_network(NETWORK_FILE)
    state_graph = build_attack_state_graph(data["network"])

    assert state_graph.number_of_nodes() == 54
    assert ("H13", "user") in state_graph.nodes
    assert ("H13", "root") in state_graph.nodes
    assert state_graph.number_of_edges() == 0



def test_trust_transitions_are_added():
    data = load_network(NETWORK_FILE)
    state_graph = build_attack_state_graph(data["network"])

    add_trust_transitions(state_graph, data["network"])

    expected_transitions = [
        (("H26", "user"), ("H18", "user")),
        (("H25", "user"), ("H16", "user")),
        (("H11", "root"), ("H13", "root")),
        (("H17", "user"), ("H20", "user")),
    ]

    assert state_graph.number_of_edges() == 4

    for source, destination in expected_transitions:
        assert state_graph.has_edge(source, destination)

    assert not state_graph.has_edge(
        ("H26", "user"), ("H20", "user")
    )
    assert not state_graph.has_edge(
        ("H18", "user"), ("H21", "user")
    )
    assert not state_graph.has_edge(
        ("H16", "user"), ("H17", "user")
    )
    assert not state_graph.has_edge(
        ("H13", "root"), ("H14", "root")
    )
    assert not state_graph.has_edge(
        ("H13", "root"), ("H26", "root")
    )


def test_attacker_entry_points_are_added():
    data = load_network(NETWORK_FILE)
    state_graph = build_attack_state_graph(data["network"])

    scenarios = [
        {
            "id": "S2",
            "name": "Phished insider",
            "entry_host": "H10",
            "initial_privilege": "user",
        }
    ]

    add_attacker_entry_points(state_graph, scenarios)

    assert "S2" in state_graph.nodes
    assert state_graph.has_edge("S2", ("H10", "user"))


def test_external_firewall_entries_are_added():
    data = load_network(NETWORK_FILE)
    state_graph = build_attack_state_graph(data["network"])

    scenarios = [
        {
            "id": "S1",
            "name": "External attacker",
            "entry_zone": "internet",
        }
    ]

    add_external_firewall_entries(
        state_graph, data["network"], scenarios
    )

    assert "S1" in state_graph.nodes
    assert state_graph.out_degree("S1") > 0


def test_exploit_transitions_are_added():
    data = load_network(NETWORK_FILE)
    state_graph = build_attack_state_graph(data["network"])

    add_exploit_transitions(state_graph)

    assert state_graph.has_edge(("H01", "none"), ("H01", "user"))
    assert state_graph.has_edge(("H20", "user"), ("H20", "root"))


def test_zerologon_transition_is_added():
    data = load_network(NETWORK_FILE)
    state_graph = build_attack_state_graph(data["network"])

    add_zerologon_transition(state_graph)

    assert state_graph.has_edge(("H10", "user"), ("H13", "none"))
    assert state_graph.has_edge(("H13", "none"), ("H13", "root"))
