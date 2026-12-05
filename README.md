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

Zones planned: `wayne-ent.internal` (organization) and `riddler.wayne-ent.internal` (controlled covert-channel simulation zone). `.internal` is reserved for private use (RFC 9476).

## Conventions

- **Command location:** every command block states where it runs: Host (Windows PowerShell, for `VBoxManage`) or Guest (`oracle`, `wayne-ws01`, `watchtower`).
- **Configs:** netplan on the Ubuntu VMs, `nmcli` on Kali. Network configs are committed under `infrastructure/network/`, BIND9 configs under `infrastructure/bind9/`.
- **Time:** VM clocks are not yet aligned with the host (see Experiment 01). I will align or document timezones before generating ground-truth data in Phase IV.
- **Captures:** every packet capture is saved as a PCAP with a ground-truth note, starting from Experiment 02 onward.
- **Snapshots:** taken after each phase and recorded in the experiment write-up.

## Progress log

| Date       | Milestone                                                                                                                                               | Status                                                  |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| 2026-12-05 | M1 / Phase I: virtual network and static IPs on `oracle`                                                                                                | Done                                                    |
| 2026-12-06 | `wayne-ws01` (manual install) and `watchtower` configured; all-pairs connectivity and ICMP capture visibility observed; `s0-network-ok` snapshots taken | Done (Experiment 01 closed with documented limitations) |

### Carried-forward items from Experiment 01

- Control test for the Promiscuous setting (set `deny`, expect no third-party frames), run in Phase III with DNS traffic and saved PCAPs
- Re-test capture visibility on port 53 once BIND9 is running
- Disable `oracle`'s NAT adapter before Phase IV
- Add a temporary NAT adapter to `watchtower` for installing Zeek, then remove it
- Align or document VM timezones before Phase IV ground-truth timing

## Experiments

| #   | Title                                           | Phase | Status                                                    |
| --- | ----------------------------------------------- | ----- | --------------------------------------------------------- |
| 01  | Lab network and capture-visibility verification | I     | Closed with limitations (`experiments/01-lab-network.md`) |

## Methodology standard

Every experiment follows eight sections: Objective, Background, Infrastructure, Methodology, Evidence, Observations, Analysis, Conclusion. Claims in Analysis are labelled **observed**, **inferred** or **proved**. A high-entropy query is an indicator, not proof of exfiltration.

## Scope and ethics

All adversarial experiments run only inside the isolated lab with synthetic, harmless data. No real credentials, personal data, or third-party infrastructure is involved. Nothing here is intended for use against systems I do not own.

## Repository structure

```
watchtower/
├── README.md
├── architecture/
├── infrastructure/{network,bind9,client}/
├── experiments/
├── captures/{baseline,benign-noisy,tunneling}/
├── screenshots/
├── detection/{zeek,python}/
├── analysis/
├── security-assessment/
└── report/
```
