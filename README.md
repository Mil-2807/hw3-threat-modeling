# hw3-threat-modeling
Homework 3 for Security Governance
Deadline : 11th  December, 2026

## Installation and Usage

### Requirements

- Python 3.11
- pip
- Internet connection for retrieving vulnerability information from the NVD API

### Installation

Clone the repository and move into the project directory:

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd hw3-threat-modeling
```

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/Scripts/activate
```

Install the required dependencies:

```bash
python -m pip install -r requirements.txt
```

### Execution

Run the five core modules from the project root directory in the following order.

**1. Network loading, validation, DFD and reachability**

```bash
python script/loader.py
```

This module validates the network configuration, builds the network model, generates the Level-1 DFD and exports reachability results.

**2. STRIDE threat analysis**

```bash
python script/stride.py
```

Generates the STRIDE threat analysis and exports the identified threats.

**3. Vulnerability mapping**

```bash
python script/mapper.py
```

Retrieves CWE information from the NVD API, applies the proposed CAPEC and ATT&CK mappings, calculates mapping coverage and generates the mapping heatmap.

**4. Attack graph and risk analysis**

```bash
python script/ag.py
```

Builds the attack state graph, identifies modeled attack paths, estimates their risks and generates the attack path visualization.

**5. Security mitigation analysis**

```bash
python script/mitigate.py
```

Evaluates mitigation strategies under 30% and 60% budgets, compares Greedy and Exact optimization, and exports residual risk results.

### Automated tests

Run the test suite from the project root:

```bash
python -m pytest -v
```

The current test suite contains 32 automated tests.
### Automated tests

Run the test suite from the project root:

```bash
python -m pytest -v
```

The current test suite contains 32 automated tests.

### Generated outputs

Generated files are stored in the `output/` directory. They include:

- Data Flow Diagrams
- Reachability reports
- STRIDE threat classifications
- CVSS scores and vulnerability mappings
- Mapping coverage heatmap
- Attack path risk reports and visualization
- Mitigation optimization results and path details

Some scripts retrieve information from external sources, particularly the NVD API. Internet access is therefore required for those steps. API availability and rate limits may affect execution time.

## Task 1 – System Modeling and Security Goals

### Network model and validation

The network configuration provided for the ACME Retail Ltd scenario was loaded and validated using the Python loader script (`script/loader.py`).

The model contains:
- 7 network zones
- 27 hosts
- 28 firewall rules
- 9 trust relationships
- 10 data flows

The loader validates the JSON structure, checks unique identifiers, verifies host-to-zone references, and checks that data flows, trust relationships and firewall rules refer to valid hosts and zones.

### Data Flow Diagrams

Two Data Flow Diagrams (DFDs) were produced:

- **Level 0 DFD:** a manually designed high-level representation of the ACME Retail system and its external interactions.
- **Level 1 DFD:** an automatically generated diagram showing the network zones, hosts, data flows and trust relationships.

Trust boundaries distinguish untrusted zones (Internet and DMZ) from trusted internal zones. The diagrams are available in:
- `output/dfd_level0.png`
- `output/dfd_level1.png`

### Reachability analysis

A reachability analysis was implemented using the firewall rules defined in the network configuration.

The script expands the 28 firewall rules into 480 entries and exports:
- `output/reachability_details.csv`
- `output/reachability_matrix.csv`

The detailed output records the expanded rule information, while the matrix provides a structured view of permitted and denied communications.

An important modeling limitation is that the absence of an explicit firewall rule (`NO RULE`) is not automatically interpreted as blocked traffic. The default firewall policy would need to be confirmed before drawing that conclusion.

### Security goals

Three security goals were defined from the provided scenario:

| Goal | Target | Required privilege | Security property | Impact |
|---|---|---|---|---|
| G1 | H20 – Database | Root | Confidentiality | Exfiltration of customers' personal data |
| G2 | H13 – Domain Controller | Root | Integrity | Taking control of the domain |
| G3 | H21 – Database | User | Confidentiality | Reading payroll and general ledger data |

These goals guide the subsequent STRIDE analysis, attack graph construction and mitigation prioritization.

### Modeling assumptions and limitations

The network model is based on the supplied JSON configuration. It represents the documented hosts, zones, firewall rules, trust relationships and data flows, but does not include every operational or application-level dependency.

The firewall reachability analysis describes the configured rules rather than proving that a service is exploitable or that an application flow is operationally required.

For example, the firewall configuration allows a direct connection from H01 to H20 on port 3306, although this connection is not listed among the declared business data flows. This discrepancy should be validated with the network or application owner before changing the firewall configuration.

## Task 2 – STRIDE Threat Analysis

### Automated STRIDE analysis

The STRIDE analysis was implemented in `script/stride.py`. The script examines vulnerabilities, data flows, trust relationships and host misconfigurations to identify potential security threats.

The automated analysis generated **56 potential threat entries**:

- 42 vulnerability-based threat entries
- 3 data flow threat entries
- 9 trust relationship threat entries
- 2 misconfiguration threat entries

The results are exported to `output/stride_threats.csv`.

### STRIDE distribution

| STRIDE category | Number of findings |
|---|---:|
| Spoofing | 13 |
| Tampering | 14 |
| Repudiation | 0 |
| Information Disclosure | 10 |
| Denial of Service | 0 |
| Elevation of Privilege | 19 |
| **Total** | **56** |

Elevation of Privilege is the most frequently identified category, with 19 findings, followed by Tampering (14), Spoofing (13) and Information Disclosure (10).

No threats were automatically classified as Repudiation or Denial of Service. This does not demonstrate that these risks are absent from the infrastructure. Rather, the available network description does not provide sufficient evidence to establish specific scenarios in these categories.

For example, the presence of a central logging server (H19) and a monitoring server (H27) does not prove that logging is complete, protected or reliable. Further configuration and operational evidence would be required.

Some vulnerabilities may also affect system availability, but they were not automatically classified as Denial of Service because their primary documented impacts and exploitation conditions require separate validation.

### Five priority threats

The following five threats were selected for manual review based on their severity, exposure, potential impact and relevance to the security goals.

**1. H04 – CVE-2019-11510 (Pulse Secure)**

H04 hosts Pulse Connect Secure 9.0R3 and exposes an HTTPS service to the Internet on port 443. CVE-2019-11510 may allow an unauthenticated attacker to access sensitive files. This creates a significant information disclosure risk, particularly because the VPN service is externally accessible.

**2. H03 – CVE-2021-26855 (Microsoft Exchange)**

H03 runs Microsoft Exchange Server 2016 CU18 and exposes HTTPS to the Internet. CVE-2021-26855 is a server-side request forgery (SSRF) vulnerability that may provide an initial compromise opportunity. The firewall configuration also permits communication from H03 towards H13 on LDAP and SMB-related ports. However, this network reachability alone does not prove that the domain controller can be compromised.

**3. H17 – CVE-2017-5638 (Apache Struts)**

H17 runs Apache Struts 2.3.31 and receives application traffic from H01 on port 8080. CVE-2017-5638 may allow remote code execution. A successful compromise could provide user-level access to H17. Trust relationship T9 then provides a modeled route from H17 to H20 using database credentials stored in configuration. This makes the vulnerability particularly relevant to the confidentiality goal G1.

**4. H13 – CVE-2020-1472 (Zerologon)**

H13 is the domain controller and a critical infrastructure asset. CVE-2020-1472 may allow an attacker to bypass domain authentication under the required conditions. Successful exploitation could compromise domain integrity and enable privileged access. Trust relationships T7 and T8 also represent possible subsequent movement towards H14 and H26. The actual reachability of the required Netlogon services must be validated.

**5. H01 – CVE-2021-41773 (Apache HTTP Server)**

H01 hosts Apache HTTP Server 2.4.49 and exposes web services to the Internet. CVE-2021-41773 may allow path traversal and file disclosure, and remote code execution under specific conditions. H01 also has a modeled route towards H17 on port 8080, making this vulnerability relevant to the multi-step attack path towards H20.

These five threats were prioritized because they combine external exposure, potentially serious vulnerability impacts, privilege escalation opportunities and relevance to the defined security goals. Their practical exploitability still depends on the actual configuration, patch level and exploitation conditions.

### Host misconfiguration findings

The automated analysis also identified two threats caused by host misconfigurations.

| ID | Host | Misconfiguration | STRIDE category | Potential impact |
|---|---|---|---|---|
| MC1 | H12 – printer-floor2 | Default administrator credentials on the web interface | Spoofing | An attacker may use default credentials to impersonate an authorized user. |
| MC2 | H26 – jump-host | SSH password authentication enabled without account lockout | Spoofing | An attacker may perform repeated password attempts to impersonate the SSH user. |

Both issues affect authentication and may allow unauthorized access.

MC2 is particularly relevant because H26 is an administrative jump host in the management zone. Compromise of this host could expose privileged administrative access and trust relationships with other infrastructure systems.

### Output files

The STRIDE analysis produces the following files:

- `output/stride_threats.csv` – automated threat findings.
- `output/stride_cve_classification.csv` – proposed STRIDE classifications for the CVEs.

### Limitations and assumptions

The automated STRIDE classifications are contextual mappings used to support threat identification. They should not be interpreted as definitive or exclusive classifications of each vulnerability.

The analysis depends on the information available in the network configuration. It does not independently verify patch levels, application configurations, exploitability or the effectiveness of security controls.

The absence of Repudiation and Denial of Service findings represents a limitation in the available evidence and automated detection coverage, rather than proof that these risks do not exist.

Manual review is therefore necessary to validate the automated findings, assess operational context and identify threats that cannot be inferred from the network configuration alone.


## Task 3 — Vulnerability Mapping and Coverage

The mapping process identified 22 unique CVEs across the network infrastructure.

### Mapping coverage

- **CWE:** 19 of 22 CVEs mapped (86.4%).
- **CAPEC:** 3 of 22 CVEs mapped (13.6%).
- **MITRE ATT&CK:** 2 of 22 CVEs mapped (9.1%).

The three CAPEC mappings use CAPEC-126 (Path Traversal), derived through CWE-22 for CVE-2019-11510, CVE-2021-41773 and CVE-2021-43798.

Two CVEs currently have ATT&CK technique mappings: CVE-2019-11510 and CVE-2021-41773. CVE-2021-43798 remains unmapped to ATT&CK because no sufficiently supported association was established.

Three CVEs have no CWE mapping in the retrieved NVD data. These gaps are retained as unknown rather than filled with unsupported assumptions.

### STRIDE distribution

The CVE classification contains:

- Elevation of Privilege: 17
- Tampering: 14
- Information Disclosure: 7
- Spoofing: 2
- Repudiation: 0
- Denial of Service: 0

A CVE may be associated with multiple STRIDE categories; therefore, these counts are not mutually exclusive.

### Limitations

The mapping is incomplete, particularly at the CAPEC and ATT&CK levels. CWE mappings were retrieved from the NVD API, while CAPEC and ATT&CK associations were added only where a defensible relationship could be established. Missing mappings indicate gaps in available evidence or analysis, not an absence of security risk.

## Task 4 – Attack Graph and Risk Analysis

### Attack graph construction

A multi-step attack graph was generated using NetworkX. The model represents hosts as nodes and network flows and trust relationships as transitions.

The graph also represents attacker scenarios and privilege levels. Two initial attacker scenarios were considered:

- **S1 – External attacker:** starts outside the network with no privileges and can target Internet-facing DMZ hosts.
- **S2 – Phished insider:** starts with user privileges on workstation H10.

Attack transitions were modeled using selected vulnerabilities and their assumed exploitation preconditions. Trust relationships were used to represent possible lateral movement and privilege transitions between hosts.

### Attack paths identified

The analysis identified two modeled paths to the security goals:

- **G1 – H20, root privilege:** an external attacker compromises H01 through CVE-2021-41773, reaches H17 through CVE-2017-5638, uses the trust relationship T9 to access H20, and finally exploits CVE-2016-5195 to obtain root privileges.
- **G2 – H13, root privilege:** a phished insider starts on H10, obtains network access to H13, and exploits CVE-2020-1472 (Zerologon) to obtain root privileges.
- **G3 – H21, user privilege:** no attack path was found from the two modeled attacker scenarios.

### Risk estimation and prioritization

Attack-path likelihood was estimated by combining the assumed probabilities of the transitions along each path. The risk score was calculated using the estimated likelihood and the impact rating of the target host.

| Goal | Target | Estimated likelihood | MTAO | Impact | Risk score |
|---|---|---:|---:|---:|---:|
| G2 | H13 | 35.00% | 1.1 hours | 5/5 | 35.00/100 |
| G1 | H20 | 13.68% | 3.85 hours | 5/5 | 13.68/100 |
| G3 | H21 | No modeled path | N/A | Not evaluated | N/A |

G2 is the highest-priority modeled attack path because it has the highest estimated likelihood and the shortest mean time to attack. G1 is also critical because it targets the database server H20 and could expose customer personal information.

### Limitations and assumptions

The attack graph is a simplified representation of the infrastructure and does not prove that every modeled transition is exploitable in practice.

In particular, the G2 path assumes that the required Netlogon RPC services are reachable and that H13 is vulnerable to Zerologon. Allowing TCP port 445 alone does not establish that all exploitation requirements are satisfied.

The G1 path also depends on the assumed exploitability of the vulnerabilities and the availability of the trust relationship T9.

The absence of a modeled path to G3 does not demonstrate that H21 is safe. It indicates that the current attacker scenarios and modeled transitions did not produce a path to that goal.

The likelihood, impact, and MTAO values are illustrative estimates used to compare attack paths. They are not statistically calibrated measurements of real-world attack probability or time.

## Task 5 – Mitigation selection and risk reduction

The mitigation strategy was evaluated under two budget constraints: 30% and 60% of the total mitigation cost, corresponding to 74,010 and 148,020 respectively.

Two optimization approaches were compared: a greedy selection algorithm and an exact subset-search algorithm. Both approaches selected the same two mitigations:

- **M01 – Patch Apache httpd on H01:** cost 4,000. This mitigation blocks the modeled attack path towards H20 (G1).
- **M07 – Patch Zerologon and enforce secure channel on H13:** cost 3,000. This mitigation blocks the modeled attack path towards H13 (G2).

The total selected mitigation cost is 7,000, which is within both budget limits. Both optimization approaches reduce the modeled residual risk from 48.68 to 0 across the two identified attack paths.

The 30% and 60% budget scenarios produce identical selections because the two mitigations are sufficient to block all attack paths currently represented in the model. The additional available budget does not produce further risk reduction within the modeled scope.

An additional EDR evaluation (M14) showed that the estimated residual risk decreases from 35 to 17.5 for G2 and from 13.68 to 1.71 for G1. The estimated mean time to attack doubles from 1.1 to 2.2 hours for G2 and from 3.85 to 7.7 hours for G1. However, EDR reduces attack likelihood and increases attack time; it does not make these paths infeasible.

**Limitations:** These results depend on the modeled attack paths, assumptions, and estimated probabilities. A zero residual risk in this analysis does not mean that the entire infrastructure is risk-free. Goal G3 has no modeled attack path, and other vulnerabilities and attack scenarios require further assessment. The optimization should therefore be interpreted as a prioritization of mitigations for the currently modeled paths, rather than a complete security solution.

## Final Security Governance Assessment

### 1. What are we building?

The system is an ACME Retail Ltd network infrastructure composed of 27 hosts distributed across seven network zones. It includes public-facing services, internal application servers, databases, development systems and management infrastructure.

The system model uses hosts, services, data flows, firewall rules and trust relationships to represent the infrastructure and its trust boundaries. The Level-0 and Level-1 Data Flow Diagrams provide complementary views of the system.

### 2. What can go wrong?

The analysis identified several potential attack scenarios, including:

- Exploitation of Internet-facing services, such as H01, H03 and H04.
- Remote code execution on application server H17.
- Privilege escalation on database server H20.
- Domain compromise through the Zerologon vulnerability on H13.
- Unauthorized access through weak or default credentials.
- Lateral movement through existing trust relationships and permitted network connections.

The attack graph identified modeled paths towards G1 (H20, root) and G2 (H13, root). No path towards G3 (H21, user) was identified by the current model. This does not prove that G3 is unreachable in the real infrastructure.

### 3. What should we do about it?

The mitigation analysis prioritized controls that interrupt the modeled attack paths.

Under both the 30% and 60% budgets, the greedy and exact optimization methods selected:

- **M01:** Patch Apache on H01.
- **M07:** Patch Zerologon on H13.

The combined cost is 7,000, which is within both budget limits. In the current attack-path model, these controls block the modeled paths towards G1 and G2.

Other measures, including endpoint detection and response, remain relevant as additional layers of defense. The organization should also validate network rules, remove unnecessary trust relationships, strengthen authentication and review logging and monitoring capabilities.

### 4. Did we do a good job?

The project provides an automated and reproducible starting point for threat modeling and security governance. It includes network validation, DFD generation, reachability analysis, STRIDE classification, vulnerability mapping, attack-path analysis and mitigation optimization.

The results also have important limitations:

- Some STRIDE classifications are proposed contextual mappings and require manual validation.
- Only a subset of CVEs could be mapped to CAPEC and MITRE ATT&CK.
- Attack-path probabilities, impact scores and MTAO values are illustrative estimates, not statistically calibrated measurements.
- The attack graph represents only the scenarios and transitions explicitly modeled.
- A zero residual risk in the optimization results means that the currently modeled paths are blocked; it does not mean that the entire infrastructure is risk-free.

Overall, the project demonstrates a structured approach to identifying, prioritizing and reducing security risks. A real deployment would require further validation through configuration reviews, vulnerability testing and operational security evidence.

## Generative AI Declaration

Generative AI (ChatGPT) was used as an assistance tool during this project to support understanding of the assignment, Python development and debugging, structuring of the analysis, and improvement of technical documentation.

The generated suggestions and code were reviewed and tested during implementation. The network model, scripts, assumptions, outputs and interpretations were examined as part of the project work. Generative AI was used as support and not as a substitute for technical review or security validation.