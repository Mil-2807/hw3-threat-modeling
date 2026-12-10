# Automated Threat Modeling and Security Governance

## Project overview

This project implements an automated threat modeling pipeline for the ACME Retail network. It validates the network configuration, performs STRIDE threat analysis, maps vulnerabilities to security frameworks, generates attack paths, and evaluates mitigation strategies.

## Repository

GitHub: https://github.com/Mil-2807/hw3-threat-modeling

## Project structure

```text
hw3-threat-modeling/
├── data/
│   └── network.json
├── script/
│   ├── loader.py
│   ├── stride.py
│   ├── mapper.py
│   ├── ag.py
│   └── mitigate.py
├── test/
├── output/
├── requirements.txt
├── README.md
└── .gitignore
```

## Requirements

- Python 3.11
- pip
- Internet connection for NVD vulnerability lookups performed by the MAPPER module

## Installation

Clone the repository:

```bash
git clone https://github.com/Mil-2807/hw3-threat-modeling.git
cd hw3-threat-modeling
```

Create and activate a virtual environment:

**Windows (Git Bash):**

```bash
python -m venv .venv
source .venv/Scripts/activate
```

Install the dependencies:

```bash
python -m pip install -r requirements.txt
```

## Running the project

Run all five modules from the project root, in the following order:

```bash
python script/loader.py
python script/stride.py
python script/mapper.py
python script/ag.py
python script/mitigate.py
```

Each module performs a specific stage of the threat modeling pipeline:

1. **LOADER** – Loads and validates the network configuration, builds the network model, and generates reachability analysis and a Level 1 Data Flow Diagram.
2. **STRIDE** – Identifies potential threats affecting hosts, data flows, trust relationships, and network configurations.
3. **MAPPER** – Maps CVEs to CWE, CAPEC, MITRE ATT&CK, and STRIDE classifications.
4. **AG** – Builds attack graphs, identifies paths to security goals, and evaluates attack risk.
5. **MITIGATE** – Evaluates mitigation strategies under different budget constraints using greedy and exact optimization methods.

## Running the tests

From the project root, execute:

```bash
python -m pytest -v
```

The test suite validates the loader, network connections, attack graph, and mitigation modules.

## Output files

Generated files are stored in the `output/` directory.

They include:

- `reachability_details.csv` and `reachability_matrix.csv` – Network reachability results.
- `dfd_level1.png` – Level 1 Data Flow Diagram.
- `stride_threats.csv` – STRIDE threat analysis results.
- `cve_mapping.csv` and `mapping_heatmap.png` – Vulnerability mapping results.
- `attack_path_risks.csv` and `top_attack_paths.png` – Attack path and risk analysis.
- `mitigation_results.csv` and `mitigation_path_details.csv` – Mitigation optimization results.

## Assumptions and limitations

- The analysis is based on the network configuration and vulnerability information provided in `data/network.json`.
- Threats and attack paths represent modeled possibilities, not confirmation of successful real-world exploitation.
- MAPPER uses the NVD API; temporary service errors or connectivity issues may affect vulnerability mapping results.
- Mitigation results apply to the attack paths and security goals represented in the model.

