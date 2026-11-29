
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = PROJECT_ROOT / "script"

sys.path.insert(0, str(SCRIPT_DIR))

from loader import (
    load_network,
    validate_network_connections,
    validate_data_flow_hosts,
    validate_trust_relations,
    validate_firewall_rules,
)

NETWORK_FILE = PROJECT_ROOT / "data" / "network.json"


def load_test_data():
    return load_network(NETWORK_FILE)


def test_network_connections_validation():
    data = load_test_data()
    validate_network_connections(data)


def test_data_flow_hosts_validation():
    data = load_test_data()
    validate_data_flow_hosts(data)


def test_trust_relationships_validation():
    data = load_test_data()
    validate_trust_relations(data)


def test_firewall_rules_validation():
    data = load_test_data()
    validate_firewall_rules(data)


def test_expected_connection_counts():
    data = load_test_data()
    network = data["network"]

    assert len(network["data_flows"]) == 10
    assert len(network["trust_relations"]) == 9
    assert len(network["firewall_rules"]) == 28
