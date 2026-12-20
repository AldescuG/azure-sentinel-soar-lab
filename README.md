# Azure Sentinel Mini-SOC & Python SOAR Responder

A mini-SOC lab built with **Microsoft Sentinel**, **Sysmon**, **KQL detections**, and a custom **Python SOAR responder** with **AbuseIPDB** enrichment and optional automated **Azure NSG** containment (`DRY-RUN` enabled by default).

## Screenshots & Evidence

### 1. KQL Detection Results (Sysmon)
![Sentinel KQL Results](screenshots/01-sentinel-kql-results.png)

### 2. Automated Incident Triage Comment
![Sentinel Incident Triage](screenshots/02-sentinel-incident.png)

### 3. SOAR Script Output (Enrichment & DRY-RUN Containment)
![SOAR Script Output](screenshots/03-soar-script-output.png)
