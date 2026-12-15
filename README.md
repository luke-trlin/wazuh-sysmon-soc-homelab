# Wazuh & Sysmon Home SOC Lab

A multi-machine Security Operations Center (SOC) homelab built to practice endpoint telemetry, threat detection, and Tier 1 incident investigation across Linux and Windows.

## Lab Architecture
**SIEM Server & Attacker Node:** Linux Mint (32GB RAM) hosting Wazuh Manager, Indexer, and Dashboard via Docker Compose.
**Monitored Endpoint:** Windows Desktop (16GB RAM) running the Wazuh Agent and **Microsoft Sysmon** (configured with SwiftOnSecurity's `sysmonconfig-export.xml`).
* **Network:** Cross-OS log ingestion over local TCP (`1514`/`1515`) with custom `ufw` and Windows Defender Firewall configurations.

---

## Investigation 1: SMB Credential Brute-Force & Enumeration (`MITRE T1110`)
* **Simulation:** Used `smbclient` from Linux Mint to simulate remote password-guessing attacks against both non-existent (`FakeAdmin`) and valid Windows accounts over port `445`.
* **Telemetry & Findings:**
  * Confirmed external network source via `data.win.eventdata.ipAddress` and **`Logon Type 3`** (Network Logon).
  * Observed Wazuh correlation rule escalation (`rule.level: 10` — Multiple Windows Logon Failures).
  * Distinguished invalid usernames (`subStatus: 0xc0000064`) from valid accounts with incorrect passwords (`subStatus: 0xc000006a`).

## Investigation 2: Obfuscated PowerShell Execution (`MITRE T1059.001`)
* **Simulation:** Executed a Base64-encoded PowerShell payload (`powershell.exe -EncodedCommand ...`) on the Windows endpoint.
* **Telemetry & Findings:**
  * Captured full command-line arguments and parent-child process lineage via **Sysmon Event ID 1** (`Microsoft-Windows-Sysmon/Operational`).
  * Queried Wazuh events (`data.win.eventdata.commandLine: *EncodedCommand*`) and decoded the Base64 payload on Linux to verify benign vs. malicious intent.

---

## Key Engineering & Troubleshooting Takeaways
* Tuned Linux kernel virtual memory (`vm.max_map_count=262144`) to support OpenSearch/Wazuh Indexer stability.
* Configured Windows Event Channel forwarding in `ossec.conf` and triaged benign Sysmon Event ID 11 (FileCreate) false positives during tool deployment.
