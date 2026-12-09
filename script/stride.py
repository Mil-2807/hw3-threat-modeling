import csv
from pathlib import Path

STRIDE_CATEGORIES = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information Disclosure",
    "D": "Denial of Service",
    "E": "Elevation of Privilege"
}


def load_cve_classifications(file_path):
    """Load manual STRIDE classifications from a CSV file."""

    classifications = {}

    with open(file_path, "r", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            cve = row["CVE"].strip()
            categories = row["STRIDE"].strip()

            classifications[cve] = categories.split(";")

    return classifications

def is_firewall_access_allowed(
    source_host,
    destination_host,
    destination_port,
    hosts,
    firewall_rules
):
    """Check whether a firewall rule allows a specific connection."""

    host_zones = {
        host["id"]: host["zone"]
        for host in hosts
    }

    source_zone = (
        "internet" if source_host == "internet"
        else host_zones.get(source_host)
    )

    destination_zone = host_zones.get(destination_host)

    if not source_zone or not destination_zone:
        return False

    for rule in firewall_rules:

        if rule.get("action") != "allow":
            continue

        source_matches = (
            rule["src_zone"] == source_zone
            and rule["src_host"] in ["*", source_host]
        )

        destination_matches = (
            rule["dst_zone"] == destination_zone
            and rule["dst_host"] in ["*", destination_host]
        )

        port_matches = destination_port in rule.get("ports", [])

        if source_matches and destination_matches and port_matches:
            return True

    return False

def analyze_host_threats(network, cve_classifications):
    """Classify vulnerabilities only when their associated service
    is reachable or locally exploitable after host compromise.
    """

    threats = []

    property_by_category = {
        "S": "Authenticity",
        "T": "Integrity",
        "R": "Accountability",
        "I": "Confidentiality",
        "D": "Availability",
        "E": "Authorization"
    }

    hosts = network["hosts"]
    firewall_rules = network.get("firewall_rules", [])

    for host in hosts:
        host_id = host["id"]
        host_zone = host["zone"]

        services_by_name = {
            service.get("name", "").lower(): service
            for service in host.get("services", [])
        }

        for vulnerability in host.get("vulnerabilities", []):
            cve = vulnerability.get("cve", "Unknown CVE")
            service_name = vulnerability.get(
                "service", "Unknown service"
            ).lower()

            service = services_by_name.get(service_name)

            if service is None:
                continue

            port = service.get("port", 0)

            if port == 0:
                exposure = (
                    "Local component: exploitation requires "
                    "prior access to the host"
                )
                boundary = (
                    "Not directly network-accessible; "
                    "host compromise required"
                )

            else:
                internet_access = is_firewall_access_allowed(
                    "internet",
                    host_id,
                    port,
                    hosts,
                    firewall_rules
                )

                internal_rules = [
                    rule for rule in firewall_rules
                    if rule.get("action") == "allow"
                    and rule.get("src_zone") != "internet"
                    and rule.get("dst_zone") == host_zone
                    and rule.get("dst_host") in ["*", host_id]
                    and port in rule.get("ports", [])
                ]

                if internet_access:
                    exposure = "Directly reachable from the Internet"
                    boundary = (
                        f"Yes: internet -> {host_zone}"
                    )

                elif internal_rules:
                    source_zones = sorted({
                        rule["src_zone"]
                        for rule in internal_rules
                    })
                    exposure = (
                        "Internally reachable from: "
                        + ", ".join(source_zones)
                        + "; prior access may be required"
                    )
                    boundary = (
                        "Yes: internal network boundary"
                    )

                else:
                    continue

            categories = cve_classifications.get(cve, [])

            for category in categories:
                if category not in property_by_category:
                    continue

                category_name = STRIDE_CATEGORIES[category]

                threats.append({
                    "target": host_id,
                    "element": host_id,
                    "hostname": host_id,
                    "category": category,
                    "category_name": category_name,
                    "violated_property": property_by_category[category],
                    "trust_boundary_crossed": boundary,
                    "description": (
                        f"{cve} is associated in the dataset with "
                        f"the {service_name} service on {host_id} "
                        f"(port {port}). Exposure: {exposure}. "
                        f"Potential STRIDE impact: {category_name}. "
                        f"Actual exploitability and affected-version "
                        f"conditions require separate verification."
                    ),
                    "source": cve
                })

    return threats

def get_trust_boundary(source, destination, hosts, zones):
    """Identify whether a connection crosses a network trust boundary."""

    host_zones = {
        host["id"]: host["zone"]
        for host in hosts
    }

    zone_trust = {
        zone["id"]: zone["trusted"]
        for zone in zones
    }

    # External entities belong to the Internet zone.
    if source.startswith("ext-"):
        source_zone = "internet"
    else:
        source_zone = host_zones.get(source)

    if destination.startswith("ext-"):
        destination_zone = "internet"
    else:
        destination_zone = host_zones.get(destination)

    if source_zone not in zone_trust or destination_zone not in zone_trust:
        return "Unknown"

    if source_zone == destination_zone:
        return "No"

    if zone_trust[source_zone] != zone_trust[destination_zone]:
        return (
            f"Yes (trust boundary): "
            f"{source_zone} -> {destination_zone}"
        )

    return (
        f"Yes (network zone boundary): "
        f"{source_zone} -> {destination_zone}"
    )


def analyze_data_flow_threats(network):
    """Identify feasible threats related to data flows."""

    threats = []

    hosts = network["hosts"]
    zones = network["zones"]

    for flow in network["data_flows"]:
        flow_id = flow["id"]
        source = flow["src"]
        destination = flow["dst"]
        protocol = flow.get("protocol", "").upper()

        if protocol not in ["HTTP", "FTP"]:
            continue

        boundary = get_trust_boundary(
            source, destination, hosts, zones
        )

        threats.append({
            "target": flow_id,
            "element": flow_id,
            "hostname": f"{source} -> {destination}",
            "category": "I",
            "category_name": STRIDE_CATEGORIES["I"],
            "violated_property": "Confidentiality",
            "trust_boundary_crossed": boundary,
            "description": (
                f"The {protocol} flow from {source} to {destination} "
                f"does not provide transport encryption. "
                f"An attacker able to observe the communication path "
                f"may intercept transmitted data."
            ),
            "source": protocol
        })

    return threats

def analyze_trust_threats(network):
    """Identify trust threats supported by services and firewall rules."""

    threats = []

    hosts = network["hosts"]
    zones = network["zones"]
    firewall_rules = network.get("firewall_rules", [])

    hosts_by_id = {host["id"]: host for host in hosts}

    for relation in network["trust_relations"]:
        relation_id = relation["id"]
        source = relation["from_host"]
        destination = relation["to_host"]
        trust_type = relation["type"]
        privilege = relation["grants"]
        requires = relation.get("requires")

        destination_host = hosts_by_id.get(destination)

        if destination_host is None or source not in hosts_by_id:
            continue

        destination_services = destination_host.get("services", [])

        # SSH keys require an SSH service on the destination.
        if trust_type == "ssh-key":
            destination_services = [
                service for service in destination_services
                if service.get("name", "").lower() == "ssh"
            ]

        compatible_services = []

        for service in destination_services:
            port = service.get("port", 0)

            if port <= 0:
                continue

            if is_firewall_access_allowed(
                source,
                destination,
                port,
                hosts,
                firewall_rules
            ):
                compatible_services.append(service)

        # Do not report a network trust threat without
        # a compatible destination service and firewall rule.
        if not compatible_services:
            continue

        service_names = sorted({
            service.get("name", "unknown")
            for service in compatible_services
        })

        boundary = get_trust_boundary(
            source, destination, hosts, zones
        )

        if privilege == "root":
            category = "E"
            violated_property = "Authorization"
        else:
            category = "S"
            violated_property = "Authenticity"

        category_name = STRIDE_CATEGORIES[category]

        if requires:
            precondition = (
                f"An attacker must first obtain {requires}. "
                "Lateral movement is conditional on this privilege."
            )
        else:
            precondition = (
                f"An attacker must first compromise {source} "
                "or obtain its credentials."
            )

        threats.append({
            "target": relation_id,
            "element": relation_id,
            "hostname": f"{source} -> {destination}",
            "category": category,
            "category_name": category_name,
            "violated_property": violated_property,
            "trust_boundary_crossed": boundary,
            "description": (
                f"Abuse of the {trust_type} relationship from "
                f"{source} to {destination} may grant "
                f"{privilege} privileges through the "
                f"{', '.join(service_names)} service(s). "
                f"{precondition} "
                "The network path is permitted by the configured "
                "firewall rules; credential validity and actual "
                "exploitability require separate verification."
            ),
            "source": trust_type
        })

    return threats

def analyze_misconfiguration_threats(network):
    """Identify threats caused by actual host misconfigurations."""

    threats = []

    hosts = network["hosts"]
    zones = network["zones"]

    for host in hosts:
        for misconfiguration in host.get("misconfigurations", []):
            mc_id = misconfiguration.get("id")
            description = misconfiguration.get("description", "")
            service = misconfiguration.get("service", "Unknown service")

            if mc_id == "MC1":
                category = "S"
                violated_property = "Authenticity"
                category_name = STRIDE_CATEGORIES["S"]
                condition = (
                    "An attacker must be able to reach the web interface "
                    "and use the default credentials."
                )

            elif mc_id == "MC2":
                category = "S"
                violated_property = "Authenticity"
                category_name = STRIDE_CATEGORIES["S"]
                condition = (
                    "An attacker must be able to reach SSH and perform "
                    "password attempts against the service."
                )

            else:
                continue

            boundary = (
                f"Host zone: {host['zone']}; "
                "external boundary not established by this record"
            )

            threats.append({
                "target": host["id"],
                "element": host["id"],
                "hostname": host["id"],
                "category": category,
                "category_name": category_name,
                "violated_property": violated_property,
                "trust_boundary_crossed": boundary,
                "description": (
                    f"{description} on service {service}. {condition}"
                ),
                "source": mc_id
            })

    return threats


def export_threats_to_csv(threats, output_file):
    """Export detected threats using the required STRIDE table format."""

    output_file = Path(output_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "id",
        "element",
        "STRIDE category",
        "violated property",
        "description",
        "trust-boundary crossed"
    ]

    rows = []

    for index, threat in enumerate(threats, start=1):
        rows.append({
            "id": f"TH-{index:03d}",
            "element": threat.get("element", threat.get("target", "Unknown")),
            "STRIDE category": threat.get(
                "category_name",
                threat.get("category", "Unknown")
            ),
            "violated property": threat.get("violated_property", "To be assessed"),
            "description": threat.get("description", ""),
            "trust-boundary crossed": threat.get("trust_boundary_crossed", "Not specified")
        })

    with output_file.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nThreat report saved: {output_file.resolve()}")

def generate_stride(network, output_dir):
    """Run the complete STRIDE threat analysis."""

    output_dir = Path(output_dir)

    print("\n========== STRIDE ANALYSIS ==========")
    print("Network loaded successfully!")
    print("Zones:", len(network["zones"]))
    print("Hosts:", len(network["hosts"]))
    print("Data flows:", len(network["data_flows"]))
    print("Trust relations:", len(network["trust_relations"]))

    classification_file = (
        output_dir / "stride_cve_classification.csv"
    )

    cve_classifications = load_cve_classifications(
        classification_file
    )

    host_threats = analyze_host_threats(
        network, cve_classifications
    )
    flow_threats = analyze_data_flow_threats(network)
    trust_threats = analyze_trust_threats(network)
    misconfiguration_threats = (
        analyze_misconfiguration_threats(network)
    )

    threats = (
        host_threats
        + flow_threats
        + trust_threats
        + misconfiguration_threats
    )

    export_threats_to_csv(
        threats,
        output_dir / "stride_threats.csv"
    )

    print("\nHost threats detected:", len(host_threats))
    print("Data flow threats detected:", len(flow_threats))
    print("Trust threats detected:", len(trust_threats))
    print(
        "Misconfiguration threats detected:",
        len(misconfiguration_threats)
    )
    print("Total potential threats:", len(threats))

    for threat in threats[:10]:
        print(
            threat["target"],
            "|",
            threat["category_name"],
            "|",
            threat["source"]
        )

    print("\nSTRIDE analysis completed successfully!")

    return threats


if __name__ == "__main__":
    import json
    import sys

    project_root = Path(__file__).resolve().parent.parent
    json_file = project_root / "data" / "network.json"
    output_dir = project_root / "output"

    try:
        with json_file.open("r", encoding="utf-8") as file:
            network_data = json.load(file)

        network = network_data["network"]

        generate_stride(network, output_dir)

        print("\nStandalone STRIDE execution completed successfully.")

    except (FileNotFoundError, KeyError, ValueError) as error:
        print(f"\nERROR: {error}")
        sys.exit(1)
