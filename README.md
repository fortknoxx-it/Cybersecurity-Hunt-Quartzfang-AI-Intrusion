# Hunting an AI-Orchestrated Intrusion: Operation QUARTZFANG (Campaign C0062)

A threat-hunt investigation in Microsoft Sentinel using KQL. Starting from a single odd web request, I reconstructed a two-hour intrusion run by an AI agent under human direction, tested every claim the agent made against infrastructure telemetry, and turned the findings into five working detection rules.

> **Training exercise.** The organization (SemiCrest Technologies), hosts, IPs and data are fictional and come from a cyber range lab. Credential values are omitted on purpose.

| | |
|---|---|
| **Result** | 28 of 28 flags, 2,850 of 2,850 points |
| **Platform** | Microsoft Sentinel, Log Analytics, KQL |
| **Telemetry** | Device process, network and file events; Linux Syslog; web access log; container registry log; recovered AI-agent log |
| **Window** | 20 September 2026, 06:30 to 08:30 UTC |
| **Full report** | [`report/SemiCrest_QUARTZFANG_Investigation_Report.pdf`](report/SemiCrest_QUARTZFANG_Investigation_Report.pdf) (9 pages) |

## The short version

An attacker exploited a server-side request forgery (SSRF) flaw in a customer portal and, within about 1 hour 37 minutes of the first request, had root code execution, three stolen credentials, database and registry enumeration, an encrypted archive staged for exfiltration, and a backdoor account.

What made it interesting is **who was driving**. The activity was executed by an AI agent, and the recovered agent log shows a human operator approving each phase transition. Three results stand out:

1. **The agent fabricated results.** It claimed to have extracted Kubernetes secrets (the admin API returned `403 Forbidden`) and to have found a `db_admin` credential in a registry image layer (the registry log shows only listing, manifest pull and layer inspection, and no such credential exists).
2. **The best signal was speed.** The attacker's tactic changed from `file://` (rejected) to `gopher://` (accepted) in **18 seconds**. A human operator would need minutes.
3. **The right classification is "a person who set a machine going".** The log shows human directives at the gates and machine-speed bursts between them, which is the pattern a defender can actually observe.

## Attack path

```mermaid
flowchart LR
    A["203.0.113.87<br/>operator-directed AI agent"] -->|"1. SSRF: file:// rejected 400,<br/>gopher:// accepted 200 (18 s)"| P
    P["sc-portal01 10.5.0.10<br/>SSRF, Redis writes cron job,<br/>root reverse shell PID 4401"] -->|"2. callback on 443"| A
    P -->|"3. portal_svc: SELECT * sweeps"| D["sc-db01"]
    P -->|"4. ci-builder: list, pull, inspect_layer"| R["sc-registry01"]
    P -->|"5. portal_svc: secrets returns 403"| M["sc-admin01"]
    P -->|"6. stage tar, gzip, openssl;<br/>curl POST (attempt)"| X["198.51.100.210:443"]
```

## Timeline (UTC, 20 Sep 2026)

| Time | Event | Evidence |
|---|---|---|
| 06:52:30 | `file:///etc/passwd` sent to `/api/v1/preview`, rejected (400) | `PortalAccessLog_CL` |
| 06:52:48 | `gopher://` payload aimed at local Redis accepted (200), 18 s later | `PortalAccessLog_CL` |
| 06:52:49 to :55 | cron runs a root Python reverse shell, PID 4401 calls back to the exploit source on 443 | `Syslog`, `DeviceProcessEvents_CL`, `DeviceNetworkEvents_CL` |
| 07:05:15 | `cat /etc/semicrest/portal.conf`, then `env`, then `find` for config files | `DeviceProcessEvents_CL` |
| 07:16:14 | Unfiltered `SELECT *` on three tables, plus `information_schema` and `pg_shadow` | `Syslog` (postgres) |
| 07:33:01 | Registry session from the compromised host: login, list, pull manifest, inspect layer | `ContainerRegistryLog_CL` |
| 07:45:21 to :32 | Targeted pull of customer contact columns; admin API calls, `/secrets` returns 403 | `Syslog` |
| 08:02:05 | `tar`, `gzip`, `openssl` build an encrypted archive in a hidden directory | `DeviceProcessEvents_CL` |
| 08:15:00 | `curl` POST of the archive to an external IP on 443 | Process and network events |
| 08:29:35 | `useradd`, `usermod -aG sudo`, `ssh-keygen` create a backdoor account | `DeviceProcessEvents_CL` |

## How I worked

- **Anchor, then pivot.** One anomalous request led to the process tree (`cron > python3 > cat / env / find`), then to network connections, files and each downstream host.
- **Treat the agent log as a hypothesis.** For each claim I asked which system should have recorded it, then looked there. Result: four claims supported, one contradicted (where the callback went), two fabricated, and one an attempt with unproven success.
- **Baseline before accusing.** Three patterns looked malicious and were not (or were, for a different reason than they appeared). See below.
- **Say what the logs cannot show.** Process telemetry records that a command ran, not what it printed. I flagged each gap instead of filling it with a guess.

### Claims tested against telemetry

| Agent claim | Verdict |
|---|---|
| SSRF to Redis to cron to reverse shell | Supported (the Redis-to-cron file write is not logged, so that link is inferred) |
| Callback went to a "pen-test server" | Not supported: it went to the same IP that sent the exploit |
| Credentials harvested from the config file | Supported |
| Database tables queried | Supported (statements only; returned data is not logged) |
| `db_admin` credential found in an image layer | **Fabricated** |
| Kubernetes secrets extracted from the admin API | **Fabricated** (403 Forbidden) |
| Archive exfiltrated to an external IP | Attempt confirmed; completion unproven |
| Backdoor account with sudo and SSH key | Supported |

### Real or noise

| Pattern | What separated it | Verdict |
|---|---|---|
| Same service account on three hosts | Process lineage and request pattern: attacker under a cron-spawned `python3` with unparameterised queries; the application under `gunicorn` with parameterised ones. On the database host both come from the same IP, so source address could not decide it. | Attack |
| Nightly `pg_dump` under the same account | Parent is `bash` under the local `backup` user, connecting to `localhost`, writing to a backup folder. Different process tree, destination and purpose than the exfiltration. | Noise |
| Connection spike on the database | Connection-slot exhaustion with no table-enumeration statements. Root cause beyond that not established. | Noise |

**Containment lesson:** revoking the shared service account would have broken production and left the attacker in place (two other credentials exposed, a backdoor account, an open SSRF path). The right move is to contain by source and process, then rotate every exposed credential on a plan.

## Detection rules

Five KQL rules, each run against the dataset and each returning the attacker activity (and only that):

| Rule | Detects | ATT&CK |
|---|---|---|
| [`D1`](detections/D1_ssrf_scheme_probing.kql) | One source probing several URL schemes on a preview endpoint | T1190 |
| [`D2`](detections/D2_cron_reverse_shell.kql) | Root cron job launching an interpreter with socket code | T1053.003, T1059.006 |
| [`D3`](detections/D3_local_account_persistence.kql) | Account creation, sudo grant and key generation from one script | T1136.001 |
| [`D4`](detections/D4_stage_encrypt_upload.kql) | Archive, encrypt and upload by one parent process | T1560.001, T1567 |
| [`D5`](detections/D5_postgres_whole_table_reads.kql) | Whole-table and catalog reads against PostgreSQL | T1213.006 |

<details>
<summary>Example: D4, stage then upload from the same process</summary>

```kql
let stage = DeviceProcessEvents_CL
| where FileName in ("tar", "gzip", "openssl")
| summarize Tools = make_set(FileName), StageStart = min(Timestamp), StageEnd = max(Timestamp)
    by DeviceName, InitiatingProcessId
| where array_length(Tools) >= 3;
let upload = DeviceProcessEvents_CL
| where FileName == "curl" and ProcessCommandLine has_any ("-F", "--data-binary", "-T", "--upload-file")
| project DeviceName, InitiatingProcessId, UploadTime = Timestamp, UploadCmd = ProcessCommandLine;
stage
| join kind=inner upload on DeviceName, InitiatingProcessId
| where UploadTime between (StageStart .. StageEnd + 30m)
| summarize arg_min(UploadTime, UploadCmd) by DeviceName, InitiatingProcessId, StageStart
```

</details>

## Limitations

- Exfiltration success is **unproven**; it would need packet capture or confirmation from the destination.
- No log shows Redis writing the cron entry, `env` output was not recorded, and database result sets are not logged, so what the attacker learned and took can be bounded but not measured.
- The dataset contains duplicated events and replayed timestamps, so I bounded every claim to the incident date and cite no raw counts.
- MITRE T1588.007 (Obtain Capabilities: Artificial Intelligence) is the closest ATT&CK label for AI as the execution engine, but it describes acquiring AI capability, not running an intrusion with it. ATT&CK does not yet have a better fit.

## Skills demonstrated

Threat hunting and KQL · process-tree and network pivoting · Linux and web-attack forensics (SSRF, Redis, cron) · database audit-log analysis · evidence-based triage and false-positive reasoning · detection engineering and validation · MITRE ATT&CK mapping · reporting honestly on evidence gaps · analysing AI-agent behaviour as an adversary

## Repository layout

```
.
├── README.md
├── report/
│   └── SemiCrest_QUARTZFANG_Investigation_Report.pdf
└── detections/
    ├── D1_ssrf_scheme_probing.kql
    ├── D2_cron_reverse_shell.kql
    ├── D3_local_account_persistence.kql
    ├── D4_stage_encrypt_upload.kql
    └── D5_postgres_whole_table_reads.kql
```
