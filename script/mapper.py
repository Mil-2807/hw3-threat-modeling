import json
import csv
import ssl
import time
import urllib.request
import urllib.parse
import certifi
from collections import Counter
import matplotlib.pyplot as plt
import numpy as np


def load_network(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def load_stride_classification(file_path):
    classifications = {}

    with open(file_path, "r", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        for row in reader:
            classifications[row["CVE"]] = row["STRIDE"]

    return classifications


def collect_cves(network):
    cve_hosts = {}

    for host in network["hosts"]:
        for vulnerability in host.get("vulnerabilities", []):
            cve = vulnerability.get("cve")

            if cve:
                cve_hosts.setdefault(cve, []).append(host["id"])

    return cve_hosts


def fetch_cwe(cve_id, context):
    """Retrieve CWE information from the official NVD API."""

    params = urllib.parse.urlencode({"cveId": cve_id})
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{params}"

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "ACME-Educational-Threat-Model"}
    )

    try:
        with urllib.request.urlopen(
            request, context=context, timeout=30
        ) as response:
            data = json.load(response)

        vulnerabilities = data.get("vulnerabilities", [])

        if not vulnerabilities:
            return "Unknown"

        cve_data = vulnerabilities[0]["cve"]
        weaknesses = cve_data.get("weaknesses", [])

        cwe_ids = set()

        for weakness in weaknesses:
            for description in weakness.get("description", []):
                value = description.get("value", "")

                if value.startswith("CWE-") and value not in (
                    "NVD-CWE-noinfo",
                    "NVD-CWE-Other"
                ):
                    cwe_ids.add(value)

        if cwe_ids:
            return ";".join(sorted(cwe_ids))

        return "Unknown"

    except Exception as error:
        print(f"Could not retrieve {cve_id}: {error}")
        return "Unknown"


def create_mapping_template(
    cve_hosts, stride_data, output_file
):
    fields = [
        "CVE",
        "Hosts",
        "CWE",
        "CAPEC",
        "ATTACK_Technique",
        "ATTACK_Tactic",
        "STRIDE",
        "Mapping_Status",
        "Sources"
    ]

    context = ssl.create_default_context(
        cafile=certifi.where()
    )

    with open(
        output_file, "w", newline="", encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        total = len(cve_hosts)

        for index, (cve, hosts) in enumerate(
            sorted(cve_hosts.items()), start=1
        ):
            print(f"[{index}/{total}] Checking {cve}...")

            cwe = fetch_cwe(cve, context)

            writer.writerow({
                "CVE": cve,
                "Hosts": ";".join(hosts),
                "CWE": cwe,
                "CAPEC": "Unmapped",
                "ATTACK_Technique": "Unmapped",
                "ATTACK_Tactic": "Unmapped",
                "STRIDE": stride_data.get(cve, "Unknown"),
                "Mapping_Status": (
                    "CWE found; CAPEC and ATT&CK pending"
                    if cwe != "Unknown"
                    else "CWE unavailable; CAPEC and ATT&CK pending"
                ),
                "Sources": (
                    f"https://nvd.nist.gov/vuln/detail/{cve}"
                )
            })

            # NVD public API rate limit: wait between requests.
            if index < total:
                time.sleep(6.5)

    print("\nMapping file saved:", output_file)
    print("Unique CVEs processed:", total)

def apply_capec_mappings(rows):
    """Apply documented manual CWE-to-CAPEC mappings."""

    capec_mappings = {
        "CWE-22": {
            "capec": "CAPEC-126",
            "source": "https://capec.mitre.org/data/definitions/126.html"
        }
    }

    updated = 0

    for row in rows:
        cwe_values = row["CWE"].split(";")
        mapped_capecs = []

        for cwe in cwe_values:
            mapping = capec_mappings.get(cwe)

            if mapping:
                mapped_capecs.append(mapping["capec"])

                if mapping["source"] not in row["Sources"]:
                    row["Sources"] += "; " + mapping["source"]

        if mapped_capecs:
            row["CAPEC"] = ";".join(sorted(set(mapped_capecs)))
            row["Mapping_Status"] = (
                "CWE and CAPEC mapped; ATT&CK pending"
            )
            updated += 1

    print("Manual CAPEC mappings applied:", updated)

    return rows

def apply_attack_mappings(rows):
    """Apply documented manual MITRE ATT&CK mappings."""

    mappings = {
        "CVE-2019-11510": {
            "techniques": "T1083;T1552.001;T1059;T1133",
            "tactics": (
                "Discovery;Credential Access;"
                "Execution;Initial Access;Persistence"
            )
        },
        "CVE-2021-41773": {
            "techniques": "T1059;T1210",
            "tactics": "Execution;Lateral Movement"
        },
        "CVE-2021-43798": {
            "techniques": "Unmapped",
            "tactics": "Unmapped"
        }
    }

    updated = 0

    for row in rows:
        cve = row["CVE"]

        if cve not in mappings:
            continue

        mapping = mappings[cve]

        row["ATTACK_Technique"] = mapping["techniques"]
        row["ATTACK_Tactic"] = mapping["tactics"]

        if mapping["techniques"] == "Unmapped":
            row["Mapping_Status"] = (
                "CWE/CAPEC status retained; ATT&CK unmapped"
            )
        else:
            row["Mapping_Status"] = (
                "CWE and CAPEC mapped; manual ATT&CK mapping proposed (version 15.1)"
            )

        updated += 1

    print("Manual ATT&CK mappings processed:", updated)

    return rows

def calculate_mapping_statistics(rows):
    """Calculate CVE mapping coverage and STRIDE distribution."""

    total = len(rows)

    if total == 0:
        print("No CVE mappings available.")
        return

    cwe_mapped = sum(
        1 for row in rows
        if row["CWE"] != "Unknown"
    )

    capec_mapped = sum(
        1 for row in rows
        if row["CAPEC"] != "Unmapped"
    )

    attack_mapped = sum(
        1 for row in rows
        if row["ATTACK_Technique"] != "Unmapped"
    )

    print("\n========== CVE MAPPING COVERAGE ==========")
    print("Total unique CVEs:", total)

    for name, count in [
        ("CWE", cwe_mapped),
        ("CAPEC", capec_mapped),
        ("MITRE ATT&CK", attack_mapped)
    ]:
        percentage = count / total * 100
        print(
            f"{name}: {count} mapped, "
            f"{total - count} unmapped ({percentage:.1f}%)"
        )

    print("\n========== STRIDE DISTRIBUTION ==========")

    stride_counter = Counter()

    for row in rows:
        for category in row["STRIDE"].split(";"):
            category = category.strip()

            if category and category != "Unknown":
                stride_counter[category] += 1

    for category, count in sorted(stride_counter.items()):
        print(f"{category}: {count}")


def generate_mapping_heatmap(rows, output_file):
    """Generate an ATT&CK tactic heatmap based on mapped techniques."""

    tactics = [
        "Reconnaissance",
        "Resource Development",
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Command and Control",
        "Exfiltration",
        "Impact"
    ]

    technique_tactics = {
        "T1083": ["Discovery"],
        "T1552.001": ["Credential Access"],
        "T1059": ["Execution"],
        "T1133": ["Initial Access", "Persistence"],
        "T1210": ["Lateral Movement"]
    }

    tactic_counts = {tactic: 0 for tactic in tactics}

    for row in rows:
        techniques = row["ATTACK_Technique"].split(";")

        for technique in techniques:
            technique = technique.strip()

            for tactic in technique_tactics.get(technique, []):
                tactic_counts[tactic] += 1

    values = np.array([
        [tactic_counts[tactic]]
        for tactic in tactics
    ])

    fig, ax = plt.subplots(figsize=(9, 7))

    image = ax.imshow(
        values,
        cmap="YlGn",
        aspect="auto"
    )

    ax.set_xticks([0])
    ax.set_xticklabels(["Mapped techniques"])
    ax.set_yticks(range(len(tactics)))
    ax.set_yticklabels(tactics)

    ax.set_title("MITRE ATT&CK Technique Coverage by Tactic")

    for i, tactic in enumerate(tactics):
        ax.text(
            0, i,
            str(tactic_counts[tactic]),
            ha="center",
            va="center",
            color="black"
        )

    fig.colorbar(image, ax=ax, label="Number of technique mappings")
    plt.tight_layout()

    plt.savefig(
        output_file,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close(fig)

    print("ATT&CK tactic heatmap saved:", output_file)

def main():
    network_data = load_network("data/network.json")
    network = network_data["network"]

    stride_data = load_stride_classification(
        "output/stride_cve_classification.csv"
    )

    cve_hosts = collect_cves(network)

    # Step 1: Retrieve CWE information from NVD.
    create_mapping_template(
        cve_hosts,
        stride_data,
        "output/cve_mapping.csv"
    )

    # Step 2: Load the generated mapping file.
    with open(
        "output/cve_mapping.csv",
        "r",
        encoding="utf-8-sig"
    ) as file:
        rows = list(csv.DictReader(file))
        fields = rows[0].keys() if rows else []

    # Step 3: Apply manual CAPEC and ATT&CK mappings.
    rows = apply_capec_mappings(rows)
    rows = apply_attack_mappings(rows)

    # Step 4: Save the updated mapping file.
    with open(
        "output/cve_mapping.csv",
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    # Step 5: Calculate mapping coverage.
    calculate_mapping_statistics(rows)

    # Step 6: Generate the mapping heatmap.
    generate_mapping_heatmap(
        rows,
        "output/mapping_heatmap.png"
    )

    print("\nMAPPER analysis completed successfully.")


if __name__ == "__main__":
    main()
