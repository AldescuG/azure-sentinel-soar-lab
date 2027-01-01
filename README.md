# Azure Sentinel Mini-SOC & Python SOAR Responder

A mini-SOC lab built with **Microsoft Sentinel**, **Sysmon**, **KQL detections**, and a custom **Python SOAR responder** with **AbuseIPDB** enrichment and optional automated **Azure NSG** containment (`DRY-RUN` enabled by default).

## How it works

```text
Windows VM (Security events + Sysmon) -> Log Analytics -> Sentinel incident
    -> soar_responder.py -> AbuseIPDB lookup -> triage comment, status "Active"
                                             -> NSG deny rule (if enabled)
```

An IP is blocked only if it is public, not in `SOAR_ALLOWLIST`, has an abuse score of 50 or more and `AUTO_BLOCK_ENABLED=true`. NSG allow rules must use priority 200 or higher, because the block rules use 100-199.

## Setup

1. Send the VM's Security and Sysmon events to a Sentinel workspace.
2. Create analytics rules from `kql-detections/`, mapping `IpAddress` to the IP entity and `Computer` to the Host entity where the query returns them.
3. Create an app registration with the **Microsoft Sentinel Responder** role on the workspace and **Network Contributor** on the NSG.
4. Run:

```bash
cd soar
pip install -r requirements.txt
cp .env.example .env   # then fill it in
python soar_responder.py
```

## Screenshots & Evidence

### 1. KQL Detection Results (Sysmon)
![Sentinel KQL Results](screenshots/01-sentinel-kql-results.png)

### 2. Automated Incident Triage Comment
![Sentinel Incident Triage](screenshots/02-sentinel-incident.png)

### 3. SOAR Script Output (Enrichment & DRY-RUN Containment)
![SOAR Script Output](screenshots/03-soar-script-output.png)
