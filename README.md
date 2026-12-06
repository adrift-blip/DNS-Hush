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

BIND9 9.20 runs on `oracle` and, since Experiment 02, listens on port 53 only on `10.20.30.10` and `127.0.0.1`. Since Experiment 03, `oracle`'s recursive resolution over its NAT adapter has been captured, and its `lab-net` ACL has been shown to return REFUSED to `watchtower` when `watchtower` is outside it.

Zones: `wayne-ent.internal` (organization, live since Experiment 02) and `riddler.wayne-ent.internal` (controlled covert-channel simulation zone, planned for Phase IV). `.internal` is reserved for private use (RFC 9476).

## Conventions

- **Command location:** every command block states where it runs: Host (Windows PowerShell, for `VBoxManage` and `scp`) or Guest (`oracle`, `wayne-ws01`, `watchtower`).
- **Configs:** netplan on the Ubuntu VMs, `nmcli` on Kali. Network configs are committed under `infrastructure/network/`. BIND9 configs under `infrastructure/bind9/` are copies of the files from `oracle` and must be checked against the live files with `diff` when copied.
- **Numbering:** one number per experiment write-up (`experiments/NN-title.md`), not one per phase. A write-up may hold sub-experiments (03a, 03b, 03c).
- **Time:** write-ups use UTC. `oracle` and `wayne-ws01` report UTC. `watchtower` reported PKT (UTC+5, the same as the host) in Experiment 03, so it was changed since Experiment 01, when it was ten hours off the host. How it was changed is not recorded. The offset between the VM clocks has not been measured, so I match queries to packets by order and content, not by timestamp. `tshark -t ad` prints the local time of the analysis machine, so I use `-t ud` for UTC. I will align the clocks before generating ground-truth data in Phase IV.
- **Captures:** every packet capture is saved as a PCAP with a ground-truth note, starting from Experiment 02 onward. PCAPs that are evidence for an experiment live in `captures/experiments/`, so `baseline`, `benign-noisy` and `tunneling` hold only the evaluation datasets. The ground-truth note for an experiment PCAP is a section of that experiment's write-up. A `tshark` text summary of an experiment PCAP is saved next to it as `<pcap name>.tshark.txt`.
- **Raw evidence:** unedited terminal output for an experiment is saved as `experiments/evidence/expNN-terminal-output.txt`.
- **Screenshots:** `screenshots/expNN-description.png`, referenced from the write-up. One per sub-experiment is enough when the text output is in the write-up.
- **Missing evidence:** a write-up lists evidence that was planned and not captured, and does not describe it as observed.
- **Snapshots:** taken after each phase and recorded in the experiment write-up.

## Progress log

| Date                     | Milestone                                                                                                                                                                                                                                                                                               | Status                                                  |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| 2026-12-05               | M1 / Phase I: virtual network and static IPs on `oracle`                                                                                                                                                                                                                                                | Done                                                    |
| 2026-12-06               | `wayne-ws01` (manual install) and `watchtower` configured; all-pairs connectivity and ICMP capture visibility observed; `s0-network-ok` snapshots taken                                                                                                                                                 | Done (Experiment 01 closed with documented limitations) |
| 2026-12-06               | BIND9 installed on `oracle`; `wayne-ent.internal` served authoritatively and queried from `wayne-ws01`; AA flag confirmed in a PCAP captured on `oracle`; `s1-bind-auth` snapshot of `oracle`                                                                                                           | Done (Experiment 02 closed with documented limitations) |
| 2026-12-06 to 2026-12-07 | Experiment 03: recursive walk for `example.com` captured on `oracle`'s NAT side, cache behaviour observed (03a); `lab-net` ACL shown to return REFUSED to `watchtower` and to restore cleanly (03c); `dig +trace` (03b) not yet evidenced; `watchtower` hung and its planned captures are not available | Open (03b outstanding)                                  |

### Carried-forward items

- Control test for the Promiscuous setting (set `deny`, expect no third-party frames), run in Phase III with DNS traffic and saved PCAPs
- **Investigate the first-recursive-query SERVFAIL** seen twice in Experiment 03 (cold cache in 03a, expired record after a reconfig in 03c) before the Phase III baseline, because it would distort the baseline
- Prove the cache origin of a `+norecurse` answer by flushing again and showing the walk return (Experiment 05)
- Disable `oracle`'s NAT adapter before Phase IV, and also remove its SSH port-forward rule (host `127.0.0.1:2222`) and stop SSH, both opened in Experiment 02 to move a PCAP to the host. Experiment 03 recursion to public names depends on this adapter
- Add a temporary NAT adapter to `watchtower` for installing Zeek and for moving PCAPs to the host (decided in Experiment 03: SSH forward on host `127.0.0.1:2223`), then remove the adapter and the forward before Phase IV
- Align the VM clocks and document timezones before Phase IV ground-truth timing; measure the offset between VMs
- Experiment 04: test the record types not yet queried (AAAA, NS, MX, TXT) and TCP queries; give `allow-query` and `allow-recursion` different ACLs to separate them (Experiment 03 saw REFUSED, but both use `lab-net`); test a cached name against a restricted ACL; read the `denied` log lines
- Read `/var/log/named/query.log` and show its contents as evidence. Still open after Experiment 03
- For `exp02-auth-resolution.pcap` and `exp03a-oracle-nat.pcap`: record `capinfos` (packet count, capture end) and SHA-256. For Experiment 02, also check that the file holds no non-AA response (`dns.flags.response == 1 && !dns.flags.authoritative`)
- Regenerate the `tshark` summary of `exp03a-oracle-nat.pcap` with `-t ud`, `-E separator=,` and the IPv6 fields (`ipv6.src`, `ipv6.dst`) to confirm that the 84 rows without IPv4 addresses are IPv6
- Compare `infrastructure/bind9/named.conf.options` with the live file on `oracle` (line numbers in the Experiment 03 `grep` do not match the repository copy)
- The Experiment 02 write-up refers to `screenshots/exp02-named-conf-options.png` and `screenshots/exp02-named-start-failure.png`, which are not in `screenshots/`. Add them or remove the references

## Experiments

| #   | Title                                           | Phase | Status                                                                                     |
| --- | ----------------------------------------------- | ----- | ------------------------------------------------------------------------------------------ |
| 01  | Lab network and capture-visibility verification | I     | Closed with limitations (`experiments/01-lab-network.md`)                                  |
| 02  | Authoritative resolution with BIND9             | I     | Closed with limitations (`experiments/02-authoritative-resolution.md`)                     |
| 03  | Recursion, cache behaviour and access control   | I     | Open: 03a and 03c documented, 03b outstanding (`experiments/03-recursion-cache-acl.md`)    |
| 04  | Record types, TCP and response codes            | II    | Planned (includes separating `allow-query` from `allow-recursion`)                         |
| 05  | Caching and TTL (positive and negative)         | II    | Planned (includes the SOA-minimum test, the flush-and-repeat proof and the SERVFAIL study) |
| 06  | Baseline capture                                | III   | Planned                                                                                    |
| 07  | Tunneling simulation                            | IV    | Planned                                                                                    |

Phase V (Zeek, detection logic, evaluation) and Phase VI (security assessment) are documented under `detection/`, `analysis/` and `security-assessment/`.

## Methodology standard

Every experiment follows eight sections: Objective, Background, Infrastructure, Methodology, Evidence, Observations, Analysis, Conclusion. Claims in Analysis are labelled **observed**, **inferred** or **proved**. A high-entropy query is an indicator, not proof of exfiltration.

## Scope and ethics

All adversarial experiments run only inside the isolated lab with synthetic, harmless data. No real credentials, personal data, or third-party infrastructure is involved. Nothing here is intended for use against systems I do not own. Phases I to III use the temporary NAT adapter for ordinary public lookups (for example `example.com`), and that adapter is removed before Phase IV.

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
├── experiments/          # 01-lab-network.md, 02-authoritative-resolution.md, 03-recursion-cache-acl.md, ...
│   └── evidence/         # raw, unedited terminal output per experiment
├── captures/
│   ├── experiments/      # evidence PCAPs and their .tshark.txt summaries
│   ├── baseline/
│   ├── benign-noisy/
│   └── tunneling/
├── screenshots/
├── detection/{zeek,python}/
├── analysis/
├── security-assessment/
└── report/
```
