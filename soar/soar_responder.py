import os
import ipaddress
import requests
from dotenv import load_dotenv
from azure.identity import ClientSecretCredential
from azure.mgmt.securityinsight import SecurityInsights
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.network.models import SecurityRule

load_dotenv()

TENANT_ID = os.getenv("AZURE_TENANT_ID")
CLIENT_ID = os.getenv("AZURE_CLIENT_ID")
CLIENT_SECRET = os.getenv("AZURE_CLIENT_SECRET")
SUBSCRIPTION_ID = os.getenv("AZURE_SUBSCRIPTION_ID")
RESOURCE_GROUP = os.getenv("AZURE_RESOURCE_GROUP")
WORKSPACE_NAME = os.getenv("SENTINEL_WORKSPACE_NAME")
NSG_NAME = os.getenv("AZURE_NSG_NAME")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY")
AUTO_BLOCK = os.getenv("AUTO_BLOCK_ENABLED", "false").lower() == "true"
BLOCK_THRESHOLD = 50
ALLOWLIST = [
    ipaddress.ip_network(x.strip(), strict=False)
    for x in os.getenv("SOAR_ALLOWLIST", "").split(",")
    if x.strip()
]


def is_public_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def should_block(ip_str: str, score: int) -> bool:
    """Block only public, non-allowlisted IPs with a high abuse score."""
    if not is_public_ip(ip_str):
        return False
    if any(ipaddress.ip_address(ip_str) in net for net in ALLOWLIST):
        return False
    return score >= BLOCK_THRESHOLD


def check_abuseipdb(ip_address: str) -> dict:
    if not is_public_ip(ip_address):
        return {"score": 0, "country": "Private/Internal", "isp": "Internal Network", "reports": 0}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": ABUSEIPDB_KEY}
    params = {"ipAddress": ip_address, "maxAgeInDays": 90}

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        resp.raise_for_status()
        data = resp.json().get("data", {})
        return {
            "score": data.get("abuseConfidenceScore", 0),
            "country": data.get("countryCode", "Unknown"),
            "isp": data.get("isp", "Unknown"),
            "reports": data.get("totalReports", 0),
        }
    except Exception as exc:
        print(f"[!] AbuseIPDB lookup failed for {ip_address}: {exc}")
        return {"score": -1, "country": "Error", "isp": "Error", "reports": 0}


def block_ip_in_nsg(network_client: NetworkManagementClient, ip_address: str, incident_number: int) -> str:
    if not AUTO_BLOCK:
        return f"[DRY-RUN] NSG block skipped for {ip_address} (AUTO_BLOCK_ENABLED=false)."

    nsg = network_client.network_security_groups.get(RESOURCE_GROUP, NSG_NAME)
    rule_name = f"SOAR-Block-{ip_address.replace('.', '-')}-Inc{incident_number}"

    # Deny rules use 100-199 so they are evaluated before allow rules (200 and up).
    rules = nsg.security_rules or []
    used = {r.priority for r in rules if r.direction == "Inbound"}
    old = next((r for r in rules if r.name == rule_name), None)
    next_priority = old.priority if old else next(
        (p for p in range(100, 200) if p not in used), None
    )
    if next_priority is None:
        return f"[FAILED] No free SOAR priority between 100 and 199; {ip_address} not blocked."

    rule_params = SecurityRule(
        protocol="*",
        source_port_range="*",
        destination_port_range="*",
        source_address_prefix=f"{ip_address}/32",
        destination_address_prefix="*",
        access="Deny",
        priority=next_priority,
        direction="Inbound",
        description=f"Automated SOAR containment for Sentinel Incident #{incident_number}",
    )

    poller = network_client.security_rules.begin_create_or_update(
        RESOURCE_GROUP, NSG_NAME, rule_name, rule_params
    )
    poller.result()
    return f"[ENFORCED] Created NSG Deny rule '{rule_name}' (Priority {next_priority}) on '{NSG_NAME}'."


def run_soar_pipeline():
    print("[*] Authenticating to Azure...")
    credential = ClientSecretCredential(
        tenant_id=TENANT_ID, client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )
    sentinel_client = SecurityInsights(credential, SUBSCRIPTION_ID)
    network_client = NetworkManagementClient(credential, SUBSCRIPTION_ID)

    print(f"[*] Fetching 'New' incidents from workspace '{WORKSPACE_NAME}'...")
    incidents = sentinel_client.incidents.list(
        RESOURCE_GROUP, WORKSPACE_NAME, filter="properties/status eq 'New'"
    )

    processed = 0
    for inc in incidents:
        processed += 1
        inc_id = inc.name
        inc_num = inc.incident_number
        print(f"\n[+] Processing Incident #{inc_num}: {inc.title} (Severity: {inc.severity})")

        entities_resp = sentinel_client.incidents.list_entities(
            RESOURCE_GROUP, WORKSPACE_NAME, inc_id
        )
        attacker_ips = []
        hosts = []

        for entity in entities_resp.entities or []:
            kind = getattr(entity, "kind", "")
            if kind == "Ip" and getattr(entity, "address", None):
                attacker_ips.append(entity.address)
            elif kind == "Host" and getattr(entity, "host_name", None):
                hosts.append(entity.host_name)

        report_lines = [
            f"### Automated SOAR Triage Report (Incident #{inc_num})",
            f"- **Affected Hosts:** {', '.join(hosts) if hosts else 'None mapped'}",
        ]

        if not attacker_ips:
            report_lines.append("- **Source IPs:** No external IP entity mapped (Host-based detection).")
        else:
            for ip in set(attacker_ips):
                intel = check_abuseipdb(ip)
                print(f"    -> IP {ip} | Abuse Score: {intel['score']}% | Country: {intel['country']} | ISP: {intel['isp']}")
                report_lines.append(
                    f"- **Source IP `{ip}`:** Abuse Confidence Score = **{intel['score']}%** "
                    f"(Reports: {intel['reports']}, Country: {intel['country']}, ISP: {intel['isp']})"
                )

                if should_block(ip, intel["score"]):
                    action_msg = block_ip_in_nsg(network_client, ip, inc_num)
                    print(f"    -> Containment: {action_msg}")
                    report_lines.append(f"  - **Containment Action:** {action_msg}")

        comment_body = "\n".join(report_lines)
        sentinel_client.incident_comments.create_or_update(
            RESOURCE_GROUP,
            WORKSPACE_NAME,
            inc_id,
            f"soar-triage-{inc_num}",
            {"message": comment_body},
        )

        fresh_inc = sentinel_client.incidents.get(RESOURCE_GROUP, WORKSPACE_NAME, inc_id)
        fresh_inc.status = "Active"
        sentinel_client.incidents.create_or_update(RESOURCE_GROUP, WORKSPACE_NAME, inc_id, fresh_inc)
        print(f"    -> Posted triage comment and updated Incident #{inc_num} status to 'Active'.")

    if processed == 0:
        print("[*] No 'New' incidents found.")


if __name__ == "__main__":
    run_soar_pipeline()


