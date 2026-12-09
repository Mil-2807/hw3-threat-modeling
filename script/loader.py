import json
import sys
import csv
from pathlib import Path

import networkx as nx
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
from matplotlib.lines import Line2D


def network_preview(data):
    """Display a short preview of the JSON structure."""

    preview = {}

    for key, value in data.items():

        if isinstance(value, dict):
            preview[key] = list(value.keys())[:10]

        elif isinstance(value, list):
            preview[key] = f"List containing {len(value)} items"

        else:
            preview[key] = value

    return preview


def validate_network_data(data):
    """Validate hosts and network zones."""

    network = data["network"]

    zones = network["zones"]
    hosts = network["hosts"]

    # Check that zones and hosts are lists
    if not isinstance(zones, list):
        raise ValueError("'zones' must be a list.")

    if not isinstance(hosts, list):
        raise ValueError("'hosts' must be a list.")

    # Extract zone identifiers
    zone_ids = set()

    for zone in zones:
        if not isinstance(zone, dict) or "id" not in zone:
            raise ValueError("A zone is missing its 'id' field.")

        if zone["id"] in zone_ids:
            raise ValueError(
                f"Duplicate zone identifier: {zone['id']}"
            )

        zone_ids.add(zone["id"])

    # Check hosts
    host_ids = set()

    for host in hosts:
        if not isinstance(host, dict):
            raise ValueError("Each host must be a JSON object.")

        if "id" not in host:
            raise ValueError("A host is missing its 'id' field.")

        if host["id"] in host_ids:
            raise ValueError(
                f"Duplicate host identifier: {host['id']}"
            )

        host_ids.add(host["id"])

        if "zone" not in host:
            raise ValueError(
                f"Host {host['id']} is missing its zone."
            )

        if host["zone"] not in zone_ids:
            raise ValueError(
                f"Host {host['id']} references an unknown zone: "
                f"{host['zone']}"
            )

    print("\nHost and zone validation successful!")
    print(f"Number of zones: {len(zones)}")
    print(f"Number of hosts: {len(hosts)}")


def validate_network_connections(data):
    """Validate firewall rules, trust relations and data flows."""

    network = data["network"]

    firewall_rules = network["firewall_rules"]
    trust_relations = network["trust_relations"]
    data_flows = network["data_flows"]

    # Check that all three sections are lists
    sections = {
        "firewall_rules": firewall_rules,
        "trust_relations": trust_relations,
        "data_flows": data_flows
    }

    for name, items in sections.items():
        if not isinstance(items, list):
            raise ValueError(f"'{name}' must be a list.")

    # Check that every item is a JSON object
    for name, items in sections.items():
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                raise ValueError(
                    f"Item {index} in '{name}' must be an object."
                )

    print("\nNetwork connections validation successful!")
    print(f"Firewall rules: {len(firewall_rules)}")
    print(f"Trust relations: {len(trust_relations)}")
    print(f"Data flows: {len(data_flows)}")

def validate_data_flow_hosts(data):
    """Check that data flows reference valid endpoints."""

    network = data["network"]

    hosts = network["hosts"]
    data_flows = network["data_flows"]

    host_ids = {host["id"] for host in hosts}

    # External entities are not network hosts
    external_entities = {
        "ext-customer",
        "ext-partner",
        "ext-employee"
    }

    for flow in data_flows:

        source = flow.get("src")
        destination = flow.get("dst")

        if not source or not destination:
            raise ValueError(
                f"Data flow {flow.get('id', 'unknown')} "
                "is missing src or dst."
            )

        if source not in host_ids and source not in external_entities:
            raise ValueError(
                f"Unknown source endpoint in data flow: {source}"
            )

        if destination not in host_ids and destination not in external_entities:
            raise ValueError(
                f"Unknown destination endpoint in data flow: "
                f"{destination}"
            )

    print("\nData flow endpoint validation successful!")
    print(f"Validated data flows: {len(data_flows)}")


def validate_trust_relations(data):
    """Check that trust relations reference existing hosts."""

    network = data["network"]

    hosts = network["hosts"]
    trust_relations = network["trust_relations"]

    host_ids = {host["id"] for host in hosts}

    for relation in trust_relations:

        source = relation.get("from_host")
        destination = relation.get("to_host")

        if not source or not destination:
            raise ValueError(
                f"Trust relation {relation.get('id', 'unknown')} "
                "is missing from_host or to_host."
            )

        if source not in host_ids:
            raise ValueError(
                f"Unknown source host in trust relation: {source}"
            )

        if destination not in host_ids:
            raise ValueError(
                f"Unknown destination host in trust relation: "
                f"{destination}"
            )

    print("\nTrust relation validation successful!")
    print(f"Validated trust relations: {len(trust_relations)}")


def load_network(file_path):
    """Load and validate the basic JSON structure."""

    path = Path(file_path)

    # 1. Check if the file exists
    if not path.is_file():
        raise FileNotFoundError(
            f"Network file not found: {path}"
        )

    # 2. Parse the JSON file
    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid JSON at line {error.lineno}, "
            f"column {error.colno}: {error.msg}"
        ) from error

    # 3. Check the root type
    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object.")

    if not data:
        raise ValueError("JSON object is empty.")

    # 4. Check top-level sections
    required_sections = [
        "metadata",
        "network",
        "attacker_scenarios",
        "goals",
        "mitigations",
        "total_mitigation_cost"
    ]

    missing_sections = [
        section for section in required_sections
        if section not in data
    ]

    if missing_sections:
        raise ValueError(
            "Missing top-level sections: "
            + ", ".join(missing_sections)
        )

    # 5. Check network subsections
    required_network_sections = [
        "zones",
        "hosts",
        "firewall_rules",
        "trust_relations",
        "data_flows"
    ]

    network = data["network"]

    if not isinstance(network, dict):
        raise ValueError("'network' must be a JSON object.")

    missing_network_sections = [
        section for section in required_network_sections
        if section not in network
    ]

    if missing_network_sections:
        raise ValueError(
            "Missing network sections: "
            + ", ".join(missing_network_sections)
        )

    # 6. Display the structure
    print("\nJSON structure validated successfully!")

    print("\nAvailable sections:")
    print(
        json.dumps(
            network_preview(data),
            indent=2,
            ensure_ascii=False
        )
    )

    return data

def validate_firewall_rules(data):
    """Check that firewall rules reference valid zones, hosts and ports."""

    network = data["network"]

    zones = network["zones"]
    hosts = network["hosts"]
    firewall_rules = network["firewall_rules"]

    zone_ids = {zone["id"] for zone in zones}
    host_ids = {host["id"] for host in hosts}

    for index, rule in enumerate(firewall_rules, start=1):

        src_zone = rule.get("src_zone")
        dst_zone = rule.get("dst_zone")
        src_host = rule.get("src_host")
        dst_host = rule.get("dst_host")
        ports = rule.get("ports")
        action = rule.get("action")

        if src_zone not in zone_ids:
            raise ValueError(
                f"Firewall rule {index}: unknown source zone {src_zone}"
            )

        if dst_zone not in zone_ids:
            raise ValueError(
                f"Firewall rule {index}: unknown destination zone {dst_zone}"
            )

        if src_host != "*" and src_host not in host_ids:
            raise ValueError(
                f"Firewall rule {index}: unknown source host {src_host}"
            )

        if dst_host != "*" and dst_host not in host_ids:
            raise ValueError(
                f"Firewall rule {index}: unknown destination host {dst_host}"
            )

        if not isinstance(ports, list) or not ports:
            raise ValueError(
                f"Firewall rule {index}: ports must be a non-empty list"
            )

        for port in ports:
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                raise ValueError(
                    f"Firewall rule {index}: invalid port {port}"
                )

        if action not in {"allow", "deny"}:
            raise ValueError(
                f"Firewall rule {index}: invalid action {action}"
            )

    print("\nFirewall rules validation successful!")
    print(f"Validated firewall rules: {len(firewall_rules)}")



def build_network_model(data):
    """Build dictionaries of zones, hosts and network connections."""

    network = data["network"]

    zones_by_id = {
        zone["id"]: zone
        for zone in network["zones"]
    }

    hosts_by_id = {
        host["id"]: host
        for host in network["hosts"]
    }

    model = {
        "zones": zones_by_id,
        "hosts": hosts_by_id,
        "data_flows": network["data_flows"],
        "trust_relations": network["trust_relations"],
        "firewall_rules": network["firewall_rules"],
    }

    print("\nNetwork model built successfully!")
    print(f"Zones in model: {len(model['zones'])}")
    print(f"Hosts in model: {len(model['hosts'])}")
    print(f"Data flows in model: {len(model['data_flows'])}")
    print(f"Trust relations in model: {len(model['trust_relations'])}")
    print(f"Firewall rules in model: {len(model['firewall_rules'])}")

    return model


def print_host_summary(model):
    """Display a short summary of all network hosts."""

    print("\n========== HOST SUMMARY ==========")

    for host_id, host in model["hosts"].items():
        print(
            f"{host_id} | "
            f"{host['name']} | "
            f"Zone: {host['zone']} | "
            f"OS: {host['os']} | "
            f"Services: {len(host.get('services', []))} | "
            f"Vulnerabilities: {len(host.get('vulnerabilities', []))}"
        )

    print("==================================")


def main():
    """Main program."""

    # Find the project directory automatically
    project_root = Path(__file__).resolve().parent.parent

    # Locate network.json
    json_file = project_root / "data" / "network.json"

    try:
        network = load_network(json_file)
        validate_network_data(network)
        validate_network_connections(network)
        validate_data_flow_hosts(network)
        validate_trust_relations(network)
        validate_firewall_rules(network)

        model = build_network_model(network)

        output_dir = project_root / "output"
        generate_reachability(network["network"], output_dir)

        dfd_output = output_dir / "dfd_level1.png"
        generate_dfd_level1(network["network"], dfd_output)

        from stride import generate_stride
        generate_stride(network["network"], output_dir)

        print("\nFirst data flow:", model["data_flows"][0])
        print("\nFirst trust relation:", model["trust_relations"][0])
        print("\nFirst firewall rule:", model["firewall_rules"][0])

        print("\nExample host:", model["hosts"]["H01"]["name"])
        print("Example host zone:", model["hosts"]["H01"]["zone"])

        print("\nFirst zone:", network["network"]["zones"][0])
        print("\nFirst host:", network["network"]["hosts"][0])

        print_host_summary(model)

        print("\n" + "=" * 40)
        print(" ACME RETAIL - NETWORK LOADER")
        print("=" * 40)

        print("\nJSON successfully loaded!")

        print("\nLOADER completed successfully.")

    except (FileNotFoundError, ValueError) as error:
        print(f"\nERROR: {error}")
        sys.exit(1)


def expand_endpoint(zone, host, hosts):
    """Expand wildcard hosts into the hosts belonging to a zone."""

    if host != "*":
        return [host]

    zone_hosts = [
        item["id"]
        for item in hosts
        if item["zone"] == zone
    ]

    if not zone_hosts:
        return [f"{zone}/*"]

    return zone_hosts


def build_reachability(network):
    """Build detailed reachability entries from firewall rules."""

    hosts = network["hosts"]
    firewall_rules = network["firewall_rules"]

    entries = []

    for rule_number, rule in enumerate(firewall_rules, start=1):
        sources = expand_endpoint(
            rule["src_zone"],
            rule["src_host"],
            hosts
        )

        destinations = expand_endpoint(
            rule["dst_zone"],
            rule["dst_host"],
            hosts
        )

        for source in sources:
            for destination in destinations:
                for port in rule["ports"]:
                    entries.append({
                        "source": source,
                        "destination": destination,
                        "port": port,
                        "action": rule["action"],
                        "rule": rule_number
                    })

    return entries


def export_reachability_details(entries, output_dir):
    """Export all expanded firewall rules."""

    file_path = output_dir / "reachability_details.csv"

    with open(file_path, "w", newline="", encoding="utf-8") as file:
        fieldnames = [
            "source",
            "destination",
            "port",
            "action",
            "rule"
        ]

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(entries)

    print("Detailed rules saved:", file_path)


def export_reachability_matrix(entries, output_dir):
    """Export a source-destination reachability matrix."""

    endpoints = sorted(
        set(entry["source"] for entry in entries)
        | set(entry["destination"] for entry in entries)
    )

    matrix = {
        source: {destination: [] for destination in endpoints}
        for source in endpoints
    }

    for entry in entries:
        matrix[entry["source"]][entry["destination"]].append(
            (entry["port"], entry["action"])
        )

    file_path = output_dir / "reachability_matrix.csv"

    with open(file_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["Source / Destination"] + endpoints)

        for source in endpoints:
            row = [source]

            for destination in endpoints:
                rules = matrix[source][destination]

                if not rules:
                    value = "NO RULE"
                else:
                    allowed = sorted({
                        port for port, action in rules
                        if action == "allow"
                    })

                    denied = sorted({
                        port for port, action in rules
                        if action == "deny"
                    })

                    parts = []

                    if allowed:
                        parts.append(
                            "ALLOW: " + ",".join(map(str, allowed))
                        )

                    if denied:
                        parts.append(
                            "DENY: " + ",".join(map(str, denied))
                        )

                    value = " | ".join(parts)

                row.append(value)

            writer.writerow(row)

    print("Reachability matrix saved:", file_path)


def generate_reachability(network, output_dir):
    """Generate reachability CSV reports."""

    output_dir.mkdir(parents=True, exist_ok=True)

    entries = build_reachability(network)

    export_reachability_details(entries, output_dir)
    export_reachability_matrix(entries, output_dir)

    print("\nReachability analysis completed!")
    print("Firewall rules:", len(network["firewall_rules"]))
    print("Expanded entries:", len(entries))

    return entries

def generate_dfd_level1(network, output_path):
    """Generate a Level-1 DFD grouped by network trust zones."""

    zones = network["zones"]
    hosts = network["hosts"]
    data_flows = network["data_flows"]
    trust_relations = network["trust_relations"]

    # Create graphs
    flow_graph = nx.DiGraph()
    trust_graph = nx.DiGraph()

    # Add hosts to both graphs
    for host in hosts:
        label = f'{host["id"]}\n{host["name"]}'

        flow_graph.add_node(host["id"], label=label)
        trust_graph.add_node(host["id"], label=label)

    # External entities
    external_entities = {
        "ext-customer": "Customer",
        "ext-partner": "Partner",
        "ext-employee": "Employee",
    }

    for entity_id, label in external_entities.items():
        flow_graph.add_node(entity_id, label=label)

    # Add data flows
    for flow in data_flows:
        flow_graph.add_edge(
            flow["src"],
            flow["dst"],
            label=f'{flow["protocol"]}: {flow["data"]}'
        )

    # Add trust relations
    for relation in trust_relations:
        trust_graph.add_edge(
            relation["from_host"],
            relation["to_host"],
            label=f'{relation["type"]}: {relation["grants"]}'
        )

    # Define zone positions
    zone_positions = {
        "dmz": (0, 3),
        "corp-lan": (6, 3),
        "server-lan": (12, 3),
        "dev-lan": (0, -3),
        "db-zone": (6, -3),
        "mgmt": (12, -3),
        "internet": (-6.5, 0),
    }

    # Calculate host positions inside each zone
    positions = {}

    for zone in zones:
        zone_id = zone["id"]
        center_x, center_y = zone_positions[zone_id]

        zone_hosts = [
            host for host in hosts
            if host["zone"] == zone_id
        ]

        columns = 3
        spacing_x = 1.35
        spacing_y = 1.0

        for index, host in enumerate(zone_hosts):
            row = index // columns
            column = index % columns

            # Center the last row when it has fewer than 3 hosts
            hosts_in_row = min(
                columns,
                len(zone_hosts) - row * columns
            )

            start_x = center_x - (
                (hosts_in_row - 1) * spacing_x / 2
            )

            x = start_x + column * spacing_x
            y = center_y + 0.75 - row * spacing_y

            positions[host["id"]] = (x, y)

    # Position external entities inside the Internet zone
    positions["ext-customer"] = (-7.3, 0.8)
    positions["ext-partner"] = (-5.7, 0.8)
    positions["ext-employee"] = (-6.5, -0.8)

    # Create figure
    fig, ax = plt.subplots(figsize=(28, 18))

    # Draw trust boundaries before drawing nodes and edges
    for zone in zones:
        zone_id = zone["id"]
        center_x, center_y = zone_positions[zone_id]

        zone_hosts = [
            host for host in hosts
            if host["zone"] == zone_id
        ]

        if zone_id == "internet":
            width = 5.2
            height = 4.5
        else:
            width = 5.2
            height = 4.5

        color = "darkgreen" if zone["trusted"] else "darkorange"

        boundary = FancyBboxPatch(
            (center_x - width / 2, center_y - height / 2),
            width,
            height,
            boxstyle="round,pad=0.15",
            linewidth=2.5,
            edgecolor=color,
            facecolor=color,
            alpha=0.10,
            zorder=0
        )

        ax.add_patch(boundary)

        zone_label = (
            f'{zone_id} - '
            f'{"TRUSTED" if zone["trusted"] else "UNTRUSTED"}'
        )

        ax.text(
            center_x,
            center_y + height / 2 - 0.15,
            zone_label,
            ha="center",
            va="top",
            fontsize=10,
            fontweight="bold",
            color=color
        )

    # Draw data flows in blue
    nx.draw_networkx_edges(
        flow_graph,
        positions,
        ax=ax,
        edge_color="blue",
        style="solid",
        arrows=True,
        arrowsize=18,
        width=1.5,
        connectionstyle="arc3,rad=0.12"
    )

    # Draw trust relations in red
    nx.draw_networkx_edges(
        trust_graph,
        positions,
        ax=ax,
        edge_color="red",
        style="dashed",
        arrows=True,
        arrowsize=18,
        width=1.5,
        connectionstyle="arc3,rad=-0.12"
    )

    # Draw hosts
    host_nodes = [host["id"] for host in hosts]

    nx.draw_networkx_nodes(
        flow_graph,
        positions,
        nodelist=host_nodes,
        node_color="skyblue",
        node_size=1400,
        edgecolors="black",
        ax=ax
    )

    # Draw external entities
    nx.draw_networkx_nodes(
        flow_graph,
        positions,
        nodelist=list(external_entities.keys()),
        node_color="lightgray",
        node_shape="s",
        node_size=1500,
        edgecolors="black",
        ax=ax
    )

    # Draw labels
    nx.draw_networkx_labels(
        flow_graph,
        positions,
        labels={
            node: flow_graph.nodes[node]["label"]
            for node in flow_graph.nodes
        },
        font_size=10,
        ax=ax
    )

    # Edge labels
    nx.draw_networkx_edge_labels(
        flow_graph,
        positions,
        edge_labels=nx.get_edge_attributes(flow_graph, "label"),
        font_size=8,
        font_color="blue",
        label_pos=0.25,
        ax=ax
    )

    nx.draw_networkx_edge_labels(
        trust_graph,
        positions,
        edge_labels=nx.get_edge_attributes(trust_graph, "label"),
        font_size=8,
        font_color="red",
        label_pos=0.75,
        ax=ax
    )

    # Legend
    legend_items = [
        Line2D([0], [0], color="blue", linewidth=2,
               label="Data flow"),
        Line2D([0], [0], color="red", linewidth=2,
               linestyle="dashed", label="Trust relation"),
        Line2D([0], [0], color="darkgreen", linewidth=2,
               label="Trusted zone"),
        Line2D([0], [0], color="darkorange", linewidth=2,
               label="Untrusted zone"),
    ]

    ax.legend(handles=legend_items, loc="lower right")

    ax.set_title(
        "ACME Retail - DFD Level 1 with Trust Boundaries",
        fontsize=16,
        fontweight="bold"
    )

    ax.axis("off")
    ax.margins(0.08)
    plt.tight_layout()

    # Save PNG
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    output_path = Path(output_path).resolve()

    output_path.parent.mkdir(parents=True, exist_ok=True)

    print("Saving diagram to:", str(output_path))

    fig.savefig(
        str(output_path),
        format="png",
        dpi=300,
        bbox_inches="tight"
    )

    print("PNG saved successfully!")

    plt.close(fig)

    print("\nDFD Level 1 generated successfully!")
    print(f"Zones: {len(zones)}")
    print(f"Hosts: {len(hosts)}")
    print(f"Data flows: {len(data_flows)}")
    print(f"Trust relations: {len(trust_relations)}")
    print(f"Output: {output_path}")


if __name__ == "__main__":
    main()
