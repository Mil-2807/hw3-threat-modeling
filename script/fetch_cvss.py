
import json
import csv
import ssl
import time
import urllib.request
import urllib.parse
import certifi


CVE_IDS = [
    "CVE-2021-41773",
    "CVE-2017-5638",
    "CVE-2020-1472",
    "CVE-2016-5195",
    "CVE-2012-2122",
    "CVE-2022-0847",
    "CVE-2021-4034"
]



def fetch_cvss(cve_id, context):
    params = urllib.parse.urlencode({"cveId": cve_id})
    url = (
        "https://services.nvd.nist.gov/rest/json/cves/2.0?"
        + params
    )

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "ACME-Educational-Threat-Model"}
    )

    try:
        with urllib.request.urlopen(
            request, context=context, timeout=30
        ) as response:
            data = json.load(response)

        items = data.get("vulnerabilities", [])

        if not items:
            return ("Unknown", "Unknown", "Unknown",
                    "Unknown", "Unknown")

        cve = items[0]["cve"]
        metrics = cve.get("metrics", {})

        for version in ["cvssMetricV31", "cvssMetricV30"]:
            entries = metrics.get(version, [])

            preferred = [
                entry for entry in entries
                if entry.get("source") == "nvd@nist.gov"
            ]

            selected = preferred if preferred else entries

            if selected:
                entry = selected[0]
                metric = entry["cvssData"]

                return (
                    metric.get("baseScore", "Unknown"),
                    metric.get("baseSeverity", "Unknown"),
                    metric.get("vectorString", "Unknown"),
                    entry.get("exploitabilityScore", "Unknown"),
                    entry.get("impactScore", "Unknown")
                )

        return ("Unknown", "Unknown", "Unknown",
                "Unknown", "Unknown")

    except Exception as error:
        print(f"Error for {cve_id}: {error}")
        return ("Unknown", "Unknown", "Unknown",
                "Unknown", "Unknown")


def main():
    context = ssl.create_default_context(
        cafile=certifi.where()
    )

    output_file = "output/cvss_scores.csv"

    with open(
        output_file,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        fields = [
            "CVE", "CVSS", "Severity", "Vector",
            "Exploitability", "Impact"
        ]

        writer = csv.DictWriter(
            file,
            fieldnames=fields
        )
        writer.writeheader()

        for index, cve in enumerate(CVE_IDS):
            print(f"Checking {cve}...")

            score, severity, vector, exploitability, impact = fetch_cvss(
                cve, context
            )

            writer.writerow({
                "CVE": cve,
                "CVSS": score,
                "Severity": severity,
                "Vector": vector,
                "Exploitability": exploitability,
                "Impact": impact
            })

            if index < len(CVE_IDS) - 1:
                time.sleep(6.5)

    print("\nCVSS results saved to:", output_file)


if __name__ == "__main__":
    main()
