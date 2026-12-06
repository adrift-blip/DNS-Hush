# DNS-Hush

**DNS Infrastructure Engineering and Covert-Channel Detection Lab**

I am building a small organization's DNS infrastructure from scratch, simulating DNS-based covert communication inside an isolated lab, and developing and honestly evaluating network-level detection for it. I am doing this to build and demonstrate SOC analyst and network security skills.

**Fictional organization:** Wayne Enterprises (`wayne-ent.internal`)

## Research question

How can an organization design and operate its DNS infrastructure securely, and how effectively can network-level monitoring detect DNS tunneling-like communication?

## Lab architecture

VirtualBox Internal Network `DNS-LAB`, `10.20.30.0/24`. Isolated during all adversarial experiments.

| Host | Codename     | IP          | OS            | Role                                                 |
| ---- | ------------ | ----------- | ------------- | ---------------------------------------------------- |
| VM 1 | `oracle`     | 10.20.30.10 | Ubuntu Server | BIND9: authoritative + restricted recursive resolver |
| VM 2 | `wayne-ws01` | 10.20.30.20 | Ubuntu Server | Client workstation, traffic generation               |
| VM 3 | `watchtower` | 10.20.30.30 | Kali Linux    | Packet capture, Zeek, analysis, detection            |

Interfaces as built (Experiment 01): `oracle` `enp0s3` (lab) and `enp0s8` (NAT, temporary); `wayne-ws01` `enp0s3` (lab only); `watchtower` `eth0` (lab only, Promisc Policy: allow-all).

BIND9 9.20 runs on `oracle` and, since Experiment 02, listens on port 53 only on `10.20.30.10` and `127.0.0.1`.

Zones: `wayne-ent.internal` (organization, live since Experiment 02) and `riddler.wayne-ent.internal` (controlled covert-channel simulation zone, planned for Phase IV). `.internal` is reserved for private use (RFC 9476).

## Conventions

- **Command location:** every command block states where it runs: Host (Windows PowerShell, for `VBoxManage` and `scp`) or Guest (`oracle`, `wayne-ws01`, `watchtower`).
- **Configs:** netplan on the Ubuntu VMs, `nmcli` on Kali. Network configs are committed under `infrastructure/network/`. BIND9 configs under `infrastructure/bind9/` are copies of the files as they run on `oracle`.
- **Numbering:** one number per experiment write-up (`experiments/NN-title.md`), not one per phase.
- **Time:** VM clocks are not yet aligned with the host (see Experiments 01 and 02). `oracle` and `wayne-ws01` report UTC; the host runs UTC+5; `watchtower` was ten hours off the host in Experiment 01. I will align or document timezones before generating ground-truth data in Phase IV.
- **Captures:** every packet capture is saved as a PCAP with a ground-truth note, starting from Experiment 02 onward. PCAPs that are evidence for an experiment live in `captures/experiments/`, so `baseline`, `benign-noisy` and `tunneling` hold only the evaluation datasets. The ground-truth note for an experiment PCAP is a section of that experiment's write-up.
- **Screenshots:** `screenshots/expNN-description.png`, referenced from the write-up.
- **Snapshots:** taken after each phase and recorded in the experiment write-up.

## Progress log

| Date       | Milestone                                                                                                                                                                                     | Status                                                  |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| 2026-12-05 | M1 / Phase I: virtual network and static IPs on `oracle`                                                                                                                                      | Done                                                    |
| 2026-12-06 | `wayne-ws01` (manual install) and `watchtower` configured; all-pairs connectivity and ICMP capture visibility observed; `s0-network-ok` snapshots taken                                       | Done (Experiment 01 closed with documented limitations) |
| 2026-12-06 | BIND9 installed on `oracle`; `wayne-ent.internal` served authoritatively and queried from `wayne-ws01`; AA flag confirmed in a PCAP captured on `oracle`; `s1-bind-auth` snapshot of `oracle` | Done (Experiment 02 closed with documented limitations) |

### Carried-forward items

- Control test for the Promiscuous setting (set `deny`, expect no third-party frames), run in Phase III with DNS traffic and saved PCAPs
- Re-test capture visibility on port 53 **on `watchtower`**. Still open: Experiment 02 was captured on `oracle` because `watchtower` was powered off
- Disable `oracle`'s NAT adapter before Phase IV, and also remove its SSH port-forward rule (host `127.0.0.1:2222`) and stop SSH, both opened in Experiment 02 to move a PCAP to the host
- Add a temporary NAT adapter to `watchtower` for installing Zeek and for moving PCAPs to the host, then remove it
- Align or document VM timezones before Phase IV ground-truth timing (`oracle` and `wayne-ws01` report UTC; `watchtower` not re-checked)
- Test the record types not yet queried (AAAA, NS, MX, TXT), TCP queries and a REFUSED response (Experiment 04)
- Read `/var/log/named/query.log` and show its contents as evidence (Experiment 03 or 04)
- Verify the total packet count of `exp02-auth-resolution.pcap` and that it holds no non-AA response (`dns.flags.response == 1 && !dns.flags.authoritative`)

## Experiments

| #   | Title                                           | Phase | Status                                                                 |
| --- | ----------------------------------------------- | ----- | ---------------------------------------------------------------------- |
| 01  | Lab network and capture-visibility verification | I     | Closed with limitations (`experiments/01-lab-network.md`)              |
| 02  | Authoritative resolution with BIND9             | I     | Closed with limitations (`experiments/02-authoritative-resolution.md`) |
| 03  | Recursive versus authoritative behaviour        | I     | Next                                                                   |
| 04  | Record types and response codes                 | II    | Planned                                                                |
| 05  | Caching and TTL (positive and negative)         | II    | Planned                                                                |
| 06  | Baseline capture                                | III   | Planned                                                                |
| 07  | Tunneling simulation                            | IV    | Planned                                                                |

Phase V (Zeek, detection logic, evaluation) and Phase VI (security assessment) are documented under `detection/`, `analysis/` and `security-assessment/`.

## Methodology standard

Every experiment follows eight sections: Objective, Background, Infrastructure, Methodology, Evidence, Observations, Analysis, Conclusion. Claims in Analysis are labelled **observed**, **inferred** or **proved**. A high-entropy query is an indicator, not proof of exfiltration.

## Scope and ethics

All adversarial experiments run only inside the isolated lab with synthetic, harmless data. No real credentials, personal data, or third-party infrastructure is involved. Nothing here is intended for use against systems I do not own.

## Repository structure

```
dns-hush/
├── README.md
├── LICENSE
├── .gitignore
├── architecture/
├── infrastructure/
│   ├── network/          # netplan (oracle, wayne-ws01), nmcli notes (watchtower)
│   ├── bind9/            # named.conf.options, named.conf.local, zone files
│   └── client/
├── experiments/          # 01-lab-network.md, 02-authoritative-resolution.md, ...
├── captures/
│   ├── experiments/      # evidence PCAPs from experiments
│   ├── baseline/
│   ├── benign-noisy/
│   └── tunneling/
├── screenshots/
├── detection/{zeek,python}/
├── analysis/
├── security-assessment/
└── report/
```
