
import sys
from pathlib import Path

import pytest

# Add the project root and script directory to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = PROJECT_ROOT / "script"

sys.path.insert(0, str(SCRIPT_DIR))

from loader import load_network, validate_network_data


NETWORK_FILE = PROJECT_ROOT / "data" / "network.json"


def test_network_file_exists():
    assert NETWORK_FILE.exists()


def test_network_loads_successfully():
    data = load_network(NETWORK_FILE)
    assert isinstance(data, dict)
    assert "network" in data


def test_network_has_expected_number_of_zones_and_hosts():
    data = load_network(NETWORK_FILE)
    network = data["network"]

    assert len(network["zones"]) == 7
    assert len(network["hosts"]) == 27


def test_network_validation_succeeds():
    data = load_network(NETWORK_FILE)
    result = validate_network_data(data)

    assert result is True or result is None
