# Automated Tests

## Overview

This directory contains automated tests for validating the network model, network connections, attack graph construction, and mitigation analysis.

The tests use **pytest** and validate the expected behavior of the main project components.

## Test Files

| Test file | Description |
|---|---|
| `test_loader.py` | Checks network file existence, loading, and basic validation. |
| `test_network_connections.py` | Validates network connections, data flows, trust relationships, and firewall rules. |
| `test_attack_graph.py` | Tests attack graph construction, host privilege states, attacker entry points, trust transitions, and exploit transitions. |
| `test_mitigation.py` | Tests mitigation budgets, residual risk calculations, EDR effects, greedy and exact optimization, and CSV export. |

## Running the Tests

From the project root directory, execute:

```bash
python -m pytest -v
```

## Test Results

The current test suite contains **32 automated tests**.

Latest execution result:

- 32 tests passed
- 0 tests failed

## Scope and Limitations

The tests validate the main loading, graph construction, and mitigation functions using the supplied network configuration and controlled test data.

STRIDE classification and vulnerability mapping are not yet covered by dedicated automated tests. Their generated outputs should therefore also be reviewed as part of the project validation.