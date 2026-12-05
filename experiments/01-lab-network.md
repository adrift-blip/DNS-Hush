# Experiment 01: Lab Network and Capture-Visibility Verification

**Date:** 2026-12-05 to 2026-12-06
**Phase:** I
**VM snapshot used:** s0-network-ok (taken on all three VMs after verification; recorded as text, no screenshot)
**Evidence files:** `screenshots/exp01-three-vm-ping-capture.png`, raw terminal output in section 5. No PCAP was saved for this experiment (see section 8).

## 1. Objective

Build the three-VM isolated lab network, assign static addresses, confirm every host can reach the others, and verify that `watchtower` can capture traffic between two other hosts. Phase III depends on this last point.

## 2. Background

- **VirtualBox Internal Network:** VMs that name the same internal network share one virtual Layer 2 segment with no host or internet connectivity. Adapters must use exactly the same network name (`DNS-LAB`); a typo creates a separate, isolated network. This is my isolation boundary for the tunneling experiments.
- **Promiscuous mode:** a NIC normally drops frames not addressed to it. The internal network behaves like a switch, so a third host does not see traffic between two others unless its adapter is set to _Promiscuous Mode: Allow All_. This plays the role of a SPAN/mirror port. Note that `tcpdump` also puts the guest's NIC into promiscuous mode by default, but that only affects the guest OS. It does not change which frames VirtualBox delivers to the VM. They are two separate layers.
- **Static addressing:** servers need fixed addresses because clients and zone files refer to them. `/24` means 24 network bits, leaving 254 usable host addresses. I configured no gateway on the lab NIC because nothing is routed out of the lab.
- **Netplan:** Ubuntu's YAML network configuration front end (renders to systemd-networkd on Server). **NetworkManager (`nmcli`)** does the same job on Kali.
- References: VirtualBox manual, Networking modes, Internal Networking (TO CITE exact section); `netplan.io` documentation.

## 3. Infrastructure

| Host         | Lab NIC (Internal `DNS-LAB`)                      | Second NIC                                                                                            |
| ------------ | ------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `oracle`     | `enp0s3`, 10.20.30.10/24                          | `enp0s8`, NAT (10.0.3.15), package installs only; **still enabled, must be disabled before Phase IV** |
| `wayne-ws01` | `enp0s3`, 10.20.30.20/24, Promisc Policy: deny    | None (NIC 2 to 8 disabled)                                                                            |
| `watchtower` | `eth0`, 10.20.30.30/24, Promisc Policy: allow-all | None (NIC 2 to 8 disabled). A temporary NAT adapter will be needed to install Zeek                    |

Config files (also committed under `infrastructure/`): netplan for `oracle` and `wayne-ws01` (section 4), `nmcli` profile settings for `watchtower` (section 4).

## 4. Methodology

All VirtualBox commands run on the **Windows host (PowerShell)**. Everything else runs in the named guest.

### 4.1 Create `oracle`

Host (PowerShell, VM powered off):

```powershell
cd "C:\Program Files\Oracle\VirtualBox"
.\VBoxManage.exe modifyvm "oracle" --nic1 intnet --intnet1 DNS-LAB --nic2 nat
```

Guest `oracle`: find the interface names, then configure the static address.

```bash
ip -br a
sudo nano /etc/netplan/50-lab.yaml
```

```yaml
network:
  version: 2
  ethernets:
    enp0s3: # NIC1: DNS-LAB
      dhcp4: no
      addresses: [10.20.30.10/24]
    enp0s8: # NIC2: NAT, installs only
      dhcp4: yes
```

```bash
sudo chmod 600 /etc/netplan/*.yaml
sudo netplan apply
ip -br a
```

### 4.2 Create `wayne-ws01` (manual install, not a clone)

I did not clone `oracle`, because I could not find the clone option, so I installed Ubuntu Server again. This also avoids a duplicated machine-id and SSH host keys.

Host (PowerShell, VM powered off):

```powershell
.\VBoxManage.exe modifyvm "wayne-ws01" --nic1 intnet --intnet1 DNS-LAB --nic2 none
.\VBoxManage.exe showvminfo "wayne-ws01" | Select-String "NIC"
```

Guest `wayne-ws01`:

```bash
ip -br a
sudo nano /etc/netplan/50-lab.yaml
```

```yaml
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: no
      addresses: [10.20.30.20/24]
```

```bash
sudo chmod 600 /etc/netplan/*.yaml
sudo netplan apply
ip -br a
which dig
```

### 4.3 Connectivity test, both directions

```bash
ping -c 3 10.20.30.20     # Guest oracle
ping -c 3 10.20.30.10     # Guest wayne-ws01
```

### 4.4 Create `watchtower` and set its static IP

Import the Kali VirtualBox image. Host (PowerShell, VM powered off):

```powershell
.\VBoxManage.exe modifyvm "watchtower" --nic1 intnet --intnet1 DNS-LAB --nicpromisc1 allow-all
.\VBoxManage.exe showvminfo "watchtower" | Select-String "NIC"
```

Guest `watchtower` (Kali uses NetworkManager):

```bash
nmcli device status
nmcli connection show
sudo nmcli connection modify "Wired connection 1" \
  ipv4.method manual \
  ipv4.addresses 10.20.30.30/24 \
  ipv4.gateway "" \
  ipv4.dns ""
sudo nmcli connection down "Wired connection 1"
sudo nmcli connection up "Wired connection 1"
ip addr
ip route
```

### 4.5 Capture-visibility test

Guest `watchtower`, while both other VMs ping each other:

```bash
sudo tcpdump -i eth0 -n icmp
```

Guest `oracle` and `wayne-ws01` at the same time:

```bash
ping 10.20.30.20     # on oracle
ping 10.20.30.10     # on wayne-ws01
```

I did not write this capture to a file (`-w`), so the only record is the screenshot. Later captures will be saved as PCAPs.

### 4.6 Control test (not run, deferred)

To prove the Promiscuous setting is what enables visibility, I would set `--nicpromisc1 deny` on `watchtower`, repeat 4.5, expect no third-party frames, then restore `allow-all`. I did not run this in Experiment 01. I will run it during Phase III, using DNS traffic on port 53 and saving PCAPs, so the result covers the traffic type that matters.

### 4.7 Snapshot

Snapshots taken on all three VMs as `s0-network-ok`.

## 5. Evidence

### 5.1 `oracle`: `ip -br a`

```
lo               UNKNOWN        127.0.0.1/8 ::1/128
enp0s3           UP             10.20.30.10/24 fe80::a00:27ff:fee8:1069/64
enp0s8           UP             10.0.3.15/24 metric 100 fd17:625c:f037:3:a00:27ff:fe7f:da28/64 fe80::a00:27ff:fe7f:da2
```

(The last line is truncated in my copy of the output.)

### 5.2 `wayne-ws01`: `showvminfo`

```
PS> .\VBoxManage.exe showvminfo "wayne-ws01" | Select-String "NIC"

NIC 1:  MAC: 08002773A903, Attachment: Internal Network 'DNS-LAB', Cable connected: on, Trace: off (file: none), Type: 82540EM, Reported speed: 0 Mbps, Boot priority: 0, Promisc Policy: deny, Bandwidth group: none
NIC 2:  disabled
NIC 3:  disabled
NIC 4:  disabled
NIC 5:  disabled
NIC 6:  disabled
NIC 7:  disabled
NIC 8:  disabled
```

### 5.3 `wayne-ws01`: `ip -br a` and `which dig`

```
lo               UNKNOWN        127.0.0.1/8 ::1/128
enp0s3           UP             10.20.30.20/24 fe80::a00:27ff:fe73:a903/64

$ which dig
/usr/bin/dig
```

### 5.4 Ping, `oracle` to `wayne-ws01`

```
$ ping -c 3 10.20.30.20
PING 10.20.30.20 (10.20.30.20) 56(84) bytes of data.
64 bytes from 10.20.30.20: icmp_seq=1 ttl=64 time=1.60 ms
64 bytes from 10.20.30.20: icmp_seq=2 ttl=64 time=1.41 ms
64 bytes from 10.20.30.20: icmp_seq=3 ttl=64 time=1.33 ms

--- 10.20.30.20 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2004ms
rtt min/avg/max/mdev = 1.328/1.444/1.597/0.112 ms
```

### 5.5 Ping, `wayne-ws01` to `oracle`

```
$ ping -c 3 10.20.30.10
PING 10.20.30.10 (10.20.30.10) 56(84) bytes of data.
64 bytes from 10.20.30.10: icmp_seq=1 ttl=64 time=2.33 ms
64 bytes from 10.20.30.10: icmp_seq=2 ttl=64 time=1.10 ms
64 bytes from 10.20.30.10: icmp_seq=3 ttl=64 time=1.40 ms

--- 10.20.30.10 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2012ms
rtt min/avg/max/mdev = 1.102/1.610/2.334/0.525 ms
```

### 5.6 `watchtower`: static IP configuration

```
$ nmcli device status
DEVICE  TYPE      STATE                                  CONNECTION
eth0    ethernet  connecting (getting IP configuration)  Wired connection 1
lo      loopback  connected (externally)                 lo

$ nmcli connection show
NAME                UUID                                  TYPE      DEVICE
Wired connection 1  5c7af0f3-f443-3096-9885-96ff4747f955  ethernet  eth0
lo                  8497ba84-7f55-436c-8180-ba2195f0b8aa  loopback  lo

$ sudo nmcli connection modify "Wired connection 1" ipv4.method manual ipv4.addresses 10.20.30.30/24 ipv4.gateway "" ipv4.dns ""
$ sudo nmcli connection down "Wired connection 1"
Connection 'Wired connection 1' successfully deactivated (D-Bus active path: /org/freedesktop/NetworkManager/ActiveConnection/7)
$ sudo nmcli connection up "Wired connection 1"
Connection successfully activated (D-Bus active path: /org/freedesktop/NetworkManager/ActiveConnection/8)

$ ip addr
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
    inet6 ::1/128 scope host noprefixroute
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000
    link/ether 08:00:27:c3:fb:76 brd ff:ff:ff:ff:ff:ff
    inet 10.20.30.30/24 brd 10.20.30.255 scope global noprefixroute eth0
    inet6 fe80::510d:686a:adb1:5da6/64 scope link noprefixroute

$ ip route
10.20.30.0/24 dev eth0 proto kernel scope link src 10.20.30.30 metric 100
```

(IPv6 lifetime lines omitted for brevity.)

### 5.7 `watchtower`: `showvminfo`

```
PS> .\VBoxManage.exe showvminfo "watchtower" | Select-String "NIC"

NIC 1:  MAC: 080027C3FB76, Attachment: Internal Network 'DNS-LAB', Cable connected: on, Trace: off (file: none), Type: 82540EM, Reported speed: 0 Mbps, Boot priority: 0, Promisc Policy: allow-all, Bandwidth group: none
NIC 2:  disabled
NIC 3:  disabled
NIC 4:  disabled
NIC 5:  disabled
NIC 6:  disabled
NIC 7:  disabled
NIC 8:  disabled
```

### 5.8 Netplan files as applied

`wayne-ws01` `/etc/netplan/50-lab.yaml`:

```yaml
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: no
      addresses: [10.20.30.20/24]
```

`oracle` `/etc/netplan/50-lab.yaml`:

```yaml
network:
  version: 2
  ethernets:
    enp0s3: # NIC1: DNS-LAB
      dhcp4: no
      addresses: [10.20.30.10/24]
    enp0s8: # NIC2: NAT, installs only
      dhcp4: yes
```

### 5.9 Capture visibility: `watchtower` sees traffic between the other two hosts

Screenshot: `screenshots/exp01-three-vm-ping-capture.png`. It shows all three VM windows at once: continuous pings on `oracle` (to 10.20.30.20) and `wayne-ws01` (to 10.20.30.10), and `tcpdump` on `watchtower`.

`watchtower` command and excerpt (transcribed from the screenshot):

```
$ sudo tcpdump -i eth0 -n icmp
tcpdump: verbose output suppressed, use -v[v] ... for full protocol decode
listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
17:26:42.617608 IP 10.20.30.10 > 10.20.30.20: ICMP echo request, id 6716, seq 11, length 64
17:26:42.619299 IP 10.20.30.20 > 10.20.30.10: ICMP echo reply, id 6716, seq 11, length 64
17:26:43.291329 IP ...: ICMP echo request, id 5552, seq 4, length 64
17:26:43.293449 IP ...: ICMP echo reply, id 5552, seq 4, length 64
(...continues for the visible ~3 seconds)
```

The `...` marks lines where I did not re-verify direction from the screenshot. This is a transcription of a screenshot, not a saved capture, so it is weaker evidence than a PCAP.

`wayne-ws01` terminal in the same screenshot, after Ctrl-C:

```
12 packets transmitted, 12 received, 0% packet loss, time 11028ms
rtt min/avg/max/mdev = 1.486/2.407/4.503/0.790 ms
```

`oracle` was still pinging (22+ replies, no loss visible) at the time of the screenshot.

### 5.10 Snapshots

Snapshots of `oracle`, `wayne-ws01` and `watchtower` were taken as `s0-network-ok`, after the tests above. Recorded as text only.

## 6. Observations

- `oracle` has `10.20.30.10/24` on `enp0s3` and a second interface `enp0s8` at `10.0.3.15/24` (NAT).
- `wayne-ws01` NIC 1 is attached to Internal Network `DNS-LAB`, NICs 2 to 8 are disabled, and its Promisc Policy is `deny`. Its only non-loopback address is `10.20.30.20/24`.
- `watchtower` NIC 1 is attached to Internal Network `DNS-LAB` with Promisc Policy `allow-all`, and NICs 2 to 8 are disabled.
- `watchtower` first showed `eth0` as "connecting (getting IP configuration)". After the `nmcli` change it has `10.20.30.30/24` on `eth0` and its routing table holds only the `10.20.30.0/24` route, with no default route.
- Pings in both directions between `oracle` and `wayne-ws01` returned 3 of 3 replies, 0% loss, round-trip averages 1.44 ms and 1.61 ms. A longer run from `wayne-ws01` returned 12 of 12.
- `tcpdump -i eth0 -n icmp` on `watchtower` printed ICMP echo requests and replies between 10.20.30.10 and 10.20.30.20 while the pings ran. Two different echo IDs (6716 and 5552) are visible, consistent with two simultaneous ping sessions.
- `dig` is present at `/usr/bin/dig` on `wayne-ws01`.
- The `watchtower` clock reads 17:27 while the Windows host clock reads 3:27 AM, a ten-hour difference.

## 7. Analysis

- **Observed:** all three hosts hold addresses in 10.20.30.0/24, and `oracle` and `wayne-ws01` reach each other in both directions with no loss.
- **Observed:** `watchtower` captured ICMP between two other hosts. It was neither source nor destination of those packets.
- **Observed:** `watchtower`'s adapter is set to Promisc Policy `allow-all`, and `wayne-ws01`'s is `deny`.
- **Inferred:** `watchtower` saw the third-party traffic _because of_ `allow-all`. I have not run a test that sets it to `deny` and shows the capture going empty, so the causal link is not **proved**. The control test is deferred to Phase III (4.6).
- **Observed:** this test used ICMP. **Inferred** only: the same visibility applies to DNS on UDP/TCP 53. I will test it in Phase II/III with BIND running.
- **Observed:** `wayne-ws01` has only one enabled adapter, attached to the internal network. **Inferred:** it has no path to the internet. I did not capture `ip route` on `wayne-ws01`, and I have not tested outbound reachability.
- **Observed:** `oracle` still has an active NAT interface (`enp0s8`). That is expected during Phase I but must be disabled before Phase IV.
- **Observed:** the `watchtower` clock and the host clock differ by ten hours. **Inferred:** Kali is set to a timezone about 5 hours behind UTC, while the host is UTC+5. This matters because ground-truth notes for the Phase IV datasets must line up with log timestamps.
- **Observed:** `watchtower` has no enabled adapter other than the lab NIC, so it currently has no internet access. **Inferred:** installing Zeek later will need a temporary NAT adapter.

## 8. Conclusion

The three VMs are on one isolated segment with static addresses, and `oracle` and `wayne-ws01` communicate in both directions. `watchtower` captured ICMP between the other two hosts while configured `allow-all`, which is the capability Phase III depends on.

Limitations:

- The visibility test used ICMP only, not DNS.
- The cause (the Promiscuous setting) is inferred, not proved. No control test was run.
- The capture was not saved as a PCAP. The only record is a screenshot, and some lines of the tcpdump transcription are not verified for direction.
- `wayne-ws01`'s lack of an internet path is inferred from its adapter configuration, not tested.
- VM clocks are not aligned with the host.

Next:

1. Install BIND9 on `oracle` and begin Experiment 02 (authoritative zone).
2. In Phase III, run the control test (4.6) with DNS traffic and save PCAPs.
3. Align or document VM timezones before any ground-truth timing in Phase IV.
4. Disable `oracle`'s NAT adapter before Phase IV.
