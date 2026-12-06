# Experiment 02: Authoritative Resolution with BIND9

**Date:** 2026-12-06
**Phase:** I
**VM snapshot used:** started from `s0-network-ok`; `s1-bind-auth` taken on `oracle` after the verification in section 5 (recorded as text, no screenshot)
**Evidence files:** `captures/experiments/exp02-auth-resolution.pcap`, `screenshots/exp02-wireshark-aa-filter.png`, raw terminal output in section 5. Configs as they ran on `oracle`: `infrastructure/bind9/`.

## 1. Objective

Install BIND9 on `oracle`, make it authoritative for `wayne-ent.internal`, restrict the addresses it listens on, and show in a packet capture that its answers carry the AA (Authoritative Answer) flag.

## 2. Background

- **Authoritative server and the AA flag:** a zone is the part of the namespace a server holds the master data for. A server answering from that data sets the AA bit in the response header (RFC 1035, section 4.1.1). A recursive resolver is a different role: it goes and finds answers on behalf of a client. BIND can do both on one machine, so I need a way to tell which role answered. The AA flag is the first test, and `dig` prints it in the flags line.
- **Three separate access controls:** `listen-on` chooses which local addresses get a socket on port 53. `allow-query` chooses which clients may ask. `allow-recursion` chooses which clients may use the server as a resolver. `allow-transfer` controls zone transfers (BIND 9 Administrator Reference Manual, `options` block). Limiting where `named` listens shrinks the exposed surface before any ACL is applied.
- **Zone file syntax:** a name ending in a dot is fully qualified. A name without one has the zone origin appended (RFC 1035, section 5.1). Forgetting a dot is the classic error. The SOA record holds the serial (`YYYYMMDDNN`, increment on every edit), the refresh, retry and expire timers (only relevant to secondaries), and a last field that is used as the negative-caching TTL (RFC 2308).
- **Negative answers:** an NXDOMAIN response carries the zone's SOA in the AUTHORITY section so a resolver can cache the "does not exist" result. The cache time is the smaller of the SOA record's TTL and the SOA minimum field (RFC 2308, sections 3 and 5).
- **CNAME:** an alias. When the target is in the same zone, the server can return the CNAME and the target record in one response (RFC 1034, section 3.6.2).
- **Query habits for this lab:** I query record types one at a time because `ANY` may return a minimal response (RFC 8482). I name the server with `@10.20.30.10` so the client's local stub resolver is out of the path. `dig` asks for type A when no type is given.
- **Validation tools:** `named-checkconf` checks the configuration files, and with `-z` it also loads every zone. `named-checkzone` checks one zone file only. I learned the difference in section 5.4.

References: BIND 9 Administrator Reference Manual; RFC 1034; RFC 1035; RFC 2308; RFC 8482.

## 3. Infrastructure

| Host         | Role in this experiment                                                                                                                                                         |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `oracle`     | BIND9 (9.20.24-1ubuntu0.5-Ubuntu per `rndc status`). `enp0s3` 10.20.30.10/24 (lab), `enp0s8` 10.0.3.15/24 (NAT, default route via 10.0.3.2). Packet capture for this experiment |
| `wayne-ws01` | Client. Sends queries explicitly to `@10.20.30.10`. Resolver configuration of this client is Phase II                                                                           |
| `watchtower` | **Powered off** to save RAM, so I captured on `oracle` instead (see section 7)                                                                                                  |

Zone served: `wayne-ent.internal` (no `riddler` zone yet, that is Phase IV).

Config files, copied from `oracle` after the experiment:

- `infrastructure/bind9/named.conf.options`
- `infrastructure/bind9/named.conf.local`
- `infrastructure/bind9/db.wayne-ent.internal`

What each does:

| Directive or record                                               | Purpose                                                                                                                    |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `acl "lab-net"`                                                   | Named address list (10.20.30.0/24 and loopback), so the subnet is defined once                                             |
| `listen-on { 10.20.30.10; 127.0.0.1; }`, `listen-on-v6 { none; }` | Bind port 53 only to the lab address and loopback, not to the NAT address or IPv6                                          |
| `allow-query`, `allow-recursion` set to `lab-net`                 | Only the lab may ask, and only the lab may use recursion                                                                   |
| `allow-transfer { none; }`                                        | No zone transfers                                                                                                          |
| `querylog yes` and the `logging` block                            | Log every query to `/var/log/named/query.log`, needed for Phases III to V                                                  |
| `zone "wayne-ent.internal"` with `type primary`                   | This server holds the master copy; transfers and dynamic updates denied; `notify no`                                       |
| Zone records                                                      | SOA, NS, MX, TXT at the apex; A records for the three VMs; `www` (A and AAAA), `mail`, `files`; `portal` as CNAME to `www` |

The `www`, `mail` and `files` addresses (10.20.30.101 to .103) are not live hosts. They exist so there are names to resolve.

## 4. Methodology

Every block states where it runs. Host is Windows PowerShell.

### 4.1 Check the NAT path and install BIND9

Guest `oracle` (NAT adapter is enabled from Experiment 01):

```bash
ip -br a
ip route
sudo apt update
sudo apt install bind9 bind9-utils
named -v
```

### 4.2 Record the listening state before restricting anything

Guest `oracle`:

```bash
sudo ss -lntup | grep named
```

### 4.3 Configure

Guest `oracle`:

```bash
sudo mkdir -p /etc/bind/zones /var/log/named
sudo chown bind:bind /var/log/named
sudo nano /etc/bind/named.conf.options
sudo nano /etc/bind/named.conf.local
sudo nano /etc/bind/zones/db.wayne-ent.internal
```

I typed the three files myself from the directive table in section 3. The files as they ran are in `infrastructure/bind9/`.

### 4.4 Validate, load, verify

Guest `oracle`:

```bash
sudo named-checkconf
sudo named-checkzone wayne-ent.internal /etc/bind/zones/db.wayne-ent.internal
sudo systemctl restart named
sudo rndc status
sudo ss -lntup | grep named
sudo journalctl -u named -n 30 --no-pager
```

If `systemctl restart named` fails, run `sudo named-checkconf -z` and `sudo journalctl -xeu named.service --no-pager | tail -40` before changing anything.

### 4.5 Start the capture

Guest `oracle`, before the queries:

```bash
sudo tcpdump -i enp0s3 -nn -s0 -w ~/exp02-auth-resolution.pcap 'port 53 and host 10.20.30.20'
```

(The file was first saved as `exp01-auth-resolution.pcap`, before I renumbered the experiments. I renamed it to `exp02-auth-resolution.pcap` without changing its contents.)

### 4.6 Send the queries

Guest `wayne-ws01`:

```bash
dig @10.20.30.10 www.wayne-ent.internal A
dig @10.20.30.10 portal.wayne-ent.internal
dig @10.20.30.10 wayne-ent.internal SOA
dig @10.20.30.10 doesnotexist.wayne-ent.internal
```

The `portal` and `doesnotexist` queries have no type, so `dig` sent type A. I stopped the capture on `oracle` with Ctrl-C afterwards.

### 4.7 Move the PCAP to the host

In VirtualBox I added a NAT port-forward rule on `oracle`'s NAT adapter: TCP, host IP `127.0.0.1`, host port `2222`, guest port `22`. The host IP is loopback, so the rule is reachable only from the Windows host itself. SSH on `oracle` runs for this transfer only.

Host (PowerShell):

```powershell
scp -P 2222 bizkit@127.0.0.1:~/exp01-auth-resolution.pcap .
```

### 4.8 Analyse

Host: open the PCAP in Wireshark and apply the display filter `dns.flags.authoritative == 1`.

### 4.9 Snapshot

Snapshot `s1-bind-auth` taken on `oracle`.

## 5. Evidence

### 5.1 `oracle`: addresses and routes

```
$ ip -br a
lo               UNKNOWN        127.0.0.1/8 ::1/128
enp0s3           UP             10.20.30.10/24 fe80::a00:27ff:fee8:1069/64
enp0s8           UP             10.0.3.15/24 metric 100 fd17:625c:f037:3:a00:27ff:fe7f:da28/64 fe80::a00:27ff:fe7f:da2

$ ip route
default via 10.0.3.2 dev enp0s8 proto dhcp src 10.0.3.15 metric 100
10.0.3.0/24 dev enp0s8 proto kernel scope link src 10.0.3.15 metric 100
10.0.3.2 dev enp0s8 proto dhcp scope link src 10.0.3.15 metric 100
10.20.30.0/24 dev enp0s3 proto kernel scope link src 10.20.30.10
192.168.0.1 via 10.0.3.2 dev enp0s8 proto dhcp src 10.0.3.15 metric 100
```

(The last `ip -br a` line is truncated in my copy of the output.)

### 5.2 `oracle`: listening sockets before I restricted `listen-on`

The first `sudo ss -lntup | grep named` printed nothing. I ran it again and got this (`named` PID 2129):

```
$ sudo ss -lntup | grep named
udp   UNCONN 0      0                                      10.0.3.15:53         0.0.0.0:*    users:(("named",pid=2129,fd=39))
udp   UNCONN 0      0                                      10.0.3.15:53         0.0.0.0:*    users:(("named",pid=2129,fd=38))
udp   UNCONN 0      0                                    10.20.30.10:53         0.0.0.0:*    users:(("named",pid=2129,fd=35))
udp   UNCONN 0      0                                    10.20.30.10:53         0.0.0.0:*    users:(("named",pid=2129,fd=34))
udp   UNCONN 0      0                                      127.0.0.1:53         0.0.0.0:*    users:(("named",pid=2129,fd=29))
udp   UNCONN 0      0                                      127.0.0.1:53         0.0.0.0:*    users:(("named",pid=2129,fd=28))
udp   UNCONN 0      0                                          [::1]:53            [::]:*    users:(("named",pid=2129,fd=42))
udp   UNCONN 0      0                                          [::1]:53            [::]:*    users:(("named",pid=2129,fd=43))
udp   UNCONN 0      0              [fe80::a00:27ff:fee8:1069]%enp0s3:53            [::]:*    users:(("named",pid=2129,fd=46))
udp   UNCONN 0      0              [fe80::a00:27ff:fee8:1069]%enp0s3:53            [::]:*    users:(("named",pid=2129,fd=47))
udp   UNCONN 0      0          [fd17:625c:f037:3:a00:27ff:fe7f:da28]:53            [::]:*    users:(("named",pid=2129,fd=50))
udp   UNCONN 0      0          [fd17:625c:f037:3:a00:27ff:fe7f:da28]:53            [::]:*    users:(("named",pid=2129,fd=51))
udp   UNCONN 0      0              [fe80::a00:27ff:fe7f:da28]%enp0s8:53            [::]:*    users:(("named",pid=2129,fd=54))
udp   UNCONN 0      0              [fe80::a00:27ff:fe7f:da28]%enp0s8:53            [::]:*    users:(("named",pid=2129,fd=55))
tcp   LISTEN 0      10                                     127.0.0.1:53         0.0.0.0:*    users:(("named",pid=2129,fd=32))
tcp   LISTEN 0      10                                     127.0.0.1:53         0.0.0.0:*    users:(("named",pid=2129,fd=30))
tcp   LISTEN 0      10                                     10.0.3.15:53         0.0.0.0:*    users:(("named",pid=2129,fd=41))
tcp   LISTEN 0      10                                     10.0.3.15:53         0.0.0.0:*    users:(("named",pid=2129,fd=40))
tcp   LISTEN 0      10                                   10.20.30.10:53         0.0.0.0:*    users:(("named",pid=2129,fd=37))
tcp   LISTEN 0      10                                   10.20.30.10:53         0.0.0.0:*    users:(("named",pid=2129,fd=36))
tcp   LISTEN 0      5                                      127.0.0.1:953        0.0.0.0:*    users:(("named",pid=2129,fd=59))
tcp   LISTEN 0      10         [fd17:625c:f037:3:a00:27ff:fe7f:da28]:53            [::]:*    users:(("named",pid=2129,fd=52))
tcp   LISTEN 0      10         [fd17:625c:f037:3:a00:27ff:fe7f:da28]:53            [::]:*    users:(("named",pid=2129,fd=53))
tcp   LISTEN 0      10                                         [::1]:53            [::]:*    users:(("named",pid=2129,fd=44))
tcp   LISTEN 0      10                                         [::1]:53            [::]:*    users:(("named",pid=2129,fd=45))
tcp   LISTEN 0      10             [fe80::a00:27ff:fee8:1069]%enp0s3:53            [::]:*    users:(("named",pid=2129,fd=48))
tcp   LISTEN 0      10             [fe80::a00:27ff:fee8:1069]%enp0s3:53            [::]:*    users:(("named",pid=2129,fd=49))
tcp   LISTEN 0      10             [fe80::a00:27ff:fe7f:da28]%enp0s8:53            [::]:*    users:(("named",pid=2129,fd=56))
tcp   LISTEN 0      10             [fe80::a00:27ff:fe7f:da28]%enp0s8:53            [::]:*    users:(("named",pid=2129,fd=57))
tcp   LISTEN 0      5                                          [::1]:953           [::]:*    users:(("named",pid=2129,fd=60))
```

### 5.3 `oracle`: configuration check and listening sockets after

Screenshot of `named.conf.options` as I typed it: `screenshots/exp02-named-conf-options.png` (the top of the file, including the `acl` block, is scrolled out of view).

```
$ sudo named-checkconf
$ sudo named-checkconf
$ sudo systemctl restart named
```

All three printed nothing. The first `ss` after the restart printed nothing again. I re-ran it and got this (`named` PID 2355):

```
$ ss -lntup | grep named
udp   UNCONN 0      0                10.20.30.10:53         0.0.0.0:*    users:(("named",pid=2355,fd=35))
udp   UNCONN 0      0                10.20.30.10:53         0.0.0.0:*    users:(("named",pid=2355,fd=34))
udp   UNCONN 0      0                  127.0.0.1:53         0.0.0.0:*    users:(("named",pid=2355,fd=29))
udp   UNCONN 0      0                  127.0.0.1:53         0.0.0.0:*    users:(("named",pid=2355,fd=28))
tcp   LISTEN 0      10                 127.0.0.1:53         0.0.0.0:*    users:(("named",pid=2355,fd=32))
tcp   LISTEN 0      10                 127.0.0.1:53         0.0.0.0:*    users:(("named",pid=2355,fd=30))
tcp   LISTEN 0      10               10.20.30.10:53         0.0.0.0:*    users:(("named",pid=2355,fd=37))
tcp   LISTEN 0      10               10.20.30.10:53         0.0.0.0:*    users:(("named",pid=2355,fd=36))
tcp   LISTEN 0      5                  127.0.0.1:953        0.0.0.0:*    users:(("named",pid=2355,fd=39))
tcp   LISTEN 0      5                      [::1]:953           [::]:*    users:(("named",pid=2355,fd=40))
```

### 5.4 `oracle`: zone check, a failed restart, and the fixed restart

After I added `named.conf.local` and the zone file:

```
$ sudo named-checkzone wayne-ent.internal /etc/bind/zones/db.wayne-ent.internal
zone wayne-ent.internal/IN: loaded serial 2026120601
OK
$ sudo systemctl restart named && sudo rndc status
Job for named.service failed because the control process exited with error code.
See "systemctl status named.service" and "journalctl -xeu named.service" for details.
```

Screenshot: `screenshots/exp02-named-start-failure.png` (it also shows the bottom half of the zone file as I typed it). I ran `sudo named-checkconf`, which reported missing semicolons in what I had just typed. I did not save the exact error text. I fixed the semicolons and ran the restart again:

```
$ sudo systemctl restart named && sudo rndc status
version: BIND 9.20.24-1ubuntu0.5-Ubuntu (Stable Release) <id:>
running on oracle: Linux x86_64 7.0.0-44-generic #44-Ubuntu SMP PREEMPT_DYNAMIC Fri Nov  6 02:38:04 UTC 2026
boot time: Sun, 06 Dec 2026 13:44:58 GMT
last configured: Sun, 06 Dec 2026 13:44:58 GMT
configuration file: /etc/bind/named.conf
CPUs found: 2
worker threads: 2
number of zones: 102 (100 automatic)
debug level: 0
xfers running: 0
xfers deferred: 0
xfers first refresh: 0
soa queries in progress: 0
query logging is ON
response logging is OFF
memory profiling is INACTIVE
recursive clients: 0/900/1000
recursive high-water: 0
tcp clients: 0/150
TCP high-water: 0
server is up and running
```

### 5.5 `oracle`: journal after the fixed restart

Excerpt (26 lines of `network unreachable` errors exist; I show 4 and omit 22 that differ only in the root-server address):

```
$ sudo journalctl -u named -n 30 --no-pager
Dec 06 13:44:58 oracle named[2771]: FIPS mode is disabled
Dec 06 13:44:58 oracle named[2771]: running
Dec 06 13:44:58 oracle named[2771]: network unreachable resolving './DNSKEY/IN': 2001:dc3::35#53
Dec 06 13:44:58 oracle named[2771]: network unreachable resolving './NS/IN': 2001:dc3::35#53
Dec 06 13:44:58 oracle named[2771]: network unreachable resolving './DNSKEY/IN': 2001:500:9f::42#53
Dec 06 13:44:58 oracle named[2771]: network unreachable resolving './NS/IN': 2001:500:9f::42#53
(22 similar lines omitted)
Dec 06 13:44:59 oracle named[2771]: managed-keys-zone: Key 20326 for zone . is now trusted (acceptance timer complete)
Dec 06 13:44:59 oracle named[2771]: managed-keys-zone: Key 38696 for zone . is now trusted (acceptance timer complete)
```

### 5.6 `wayne-ws01`: the four queries

The SOA line is cut off after `3600` in my copy of both outputs where it appears. I did not re-run the queries to get the full line.

```
$ dig @10.20.30.10 www.wayne-ent.internal A
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 www.wayne-ent.internal A
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 8671
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 3c797f0975bddea3010000006b156c481afadcd768b53bca (good)
;; QUESTION SECTION:
;www.wayne-ent.internal.                IN      A

;; ANSWER SECTION:
www.wayne-ent.internal. 3600    IN      A       10.20.30.101

;; Query time: 3 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 14:08:05 UTC 2026
;; MSG SIZE  rcvd: 95
```

```
$ dig @10.20.30.10 portal.wayne-ent.internal
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 portal.wayne-ent.internal
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 41640
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: aeb52188acc409ea010000006b156c74c8ebb7a072ef39e9 (good)
;; QUESTION SECTION:
;portal.wayne-ent.internal.     IN      A

;; ANSWER SECTION:
portal.wayne-ent.internal. 3600 IN      CNAME   www.wayne-ent.internal.
www.wayne-ent.internal. 3600    IN      A       10.20.30.101

;; Query time: 2 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 14:08:49 UTC 2026
;; MSG SIZE  rcvd: 116
```

```
$ dig @10.20.30.10 wayne-ent.internal SOA
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 wayne-ent.internal SOA
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 9860
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: f401d88c540a10b3010000006b156c9bd65e432fd93e1b39 (good)
;; QUESTION SECTION:
;wayne-ent.internal.            IN      SOA

;; ANSWER SECTION:
wayne-ent.internal.     3600    IN      SOA     ns1.wayne-ent.internal. hostmaster.wayne-ent.internal. 2026120601 3600

;; Query time: 3 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 14:09:28 UTC 2026
;; MSG SIZE  rcvd: 126
```

```
$ dig @10.20.30.10 doesnotexist.wayne-ent.internal
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 doesnotexist.wayne-ent.internal
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 48384
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: a407f0ae94103c65010000006b156cb661dea69be9f350da (good)
;; QUESTION SECTION:
;doesnotexist.wayne-ent.internal. IN    A

;; AUTHORITY SECTION:
wayne-ent.internal.     300     IN      SOA     ns1.wayne-ent.internal. hostmaster.wayne-ent.internal. 2026120601 3600

;; Query time: 0 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 14:09:55 UTC 2026
;; MSG SIZE  rcvd: 139
```

### 5.7 Wireshark: responses with the AA flag

Screenshot: `screenshots/exp02-wireshark-aa-filter.png`, display filter `dns.flags.authoritative == 1` on `exp02-auth-resolution.pcap`. Transcribed:

| No. | Time (s)   | Source      | Destination | Length | Info                                                                                                         |
| --- | ---------- | ----------- | ----------- | ------ | ------------------------------------------------------------------------------------------------------------ |
| 2   | 0.002141   | 10.20.30.10 | 10.20.30.20 | 137    | Standard query response 0x21df A www.wayne-ent.internal A 10.20.30.101 OPT                                   |
| 4   | 43.783213  | 10.20.30.10 | 10.20.30.20 | 158    | Standard query response 0xa2a8 A portal.wayne-ent.internal CNAME www.wayne-ent.internal A 10.20.30.101 OPT   |
| 6   | 82.646821  | 10.20.30.10 | 10.20.30.20 | 168    | Standard query response 0x2684 SOA wayne-ent.internal SOA ns1.wayne-ent.internal OPT                         |
| 8   | 109.683245 | 10.20.30.10 | 10.20.30.20 | 181    | Standard query response 0xbd00 No such name A doesnotexist.wayne-ent.internal SOA ns1.wayne-ent.internal OPT |

### 5.8 Cross-check: terminal output against the PCAP

| Query        | `dig` id | Wireshark id (hex to decimal) | `dig` `WHEN` (UTC) | PCAP time of response | `dig` MSG SIZE | Frame length minus 42 |
| ------------ | -------- | ----------------------------- | ------------------ | --------------------- | -------------- | --------------------- |
| www          | 8671     | 0x21df = 8671                 | 14:08:05           | 0.002 s               | 95             | 137 - 42 = 95         |
| portal       | 41640    | 0xa2a8 = 41640                | 14:08:49           | 43.783 s              | 116            | 158 - 42 = 116        |
| SOA          | 9860     | 0x2684 = 9860                 | 14:09:28           | 82.647 s              | 126            | 168 - 42 = 126        |
| doesnotexist | 48384    | 0xbd00 = 48384                | 14:09:55           | 109.683 s             | 139            | 181 - 42 = 139        |

The 42 bytes are the Ethernet (14), IPv4 (20) and UDP (8) headers. The gaps between the `dig` timestamps (44 s, 39 s, 27 s) match the gaps between the PCAP response times (43.78 s, 38.86 s, 27.04 s) to within the one-second resolution of `dig`'s `WHEN` line.

### 5.9 Ground truth for the capture

| Field                 | Value                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------- |
| Purpose               | Manual verification queries. No tunneling or synthetic data                                 |
| Source host           | `wayne-ws01` (10.20.30.20)                                                                  |
| Destination           | `oracle` (10.20.30.10), UDP port 53                                                         |
| Capture point         | `oracle`, interface `enp0s3`, filter `port 53 and host 10.20.30.20`                         |
| First and last query  | 14:08:05 and 14:09:55 UTC (from `dig` on `wayne-ws01`)                                      |
| Queries sent          | 4 (A `www`, A `portal`, SOA `wayne-ent.internal`, A `doesnotexist`)                         |
| Total packets in file | Not recorded. Frames 2, 4, 6 and 8 are the responses; I did not verify frames 1, 3, 5 and 7 |

## 6. Observations

- `oracle` has `10.20.30.10/24` on `enp0s3` and `10.0.3.15/24` on `enp0s8`, with the default route via `10.0.3.2` on `enp0s8`. `ip -br a` shows only link-local (`fe80::`) and one `fd17:` address on the IPv6 side.
- Before I restricted `listen-on`, `named` listened on port 53 (UDP and TCP) on `10.0.3.15`, `10.20.30.10`, `127.0.0.1`, `[::1]`, the link-local address of each interface and the `fd17:` address. The control channel listened on `127.0.0.1:953` and `[::1]:953`. Each address appears twice per protocol.
- After the change, `named` listened on port 53 (UDP and TCP) only on `10.20.30.10` and `127.0.0.1`. The control channel was still on `127.0.0.1:953` and `[::1]:953`. No IPv6 port 53 socket and no `10.0.3.15` socket remained.
- The first `ss -lntup | grep named` printed nothing on two occasions (before the first listing and right after a restart). Running it again printed the sockets both times.
- `named-checkzone` printed `loaded serial 2026120601` and `OK`, and the next `systemctl restart named` still failed. `named-checkconf` then reported missing semicolons. After I fixed them, the restart worked and `rndc status` reported `server is up and running`, `query logging is ON`, `number of zones: 102 (100 automatic)` and `worker threads: 2`.
- The journal shows `network unreachable` errors for `./DNSKEY/IN` and `./NS/IN` against IPv6 root-server addresses (`2001:...`, `2801:...`) within the same second as startup. One second later, keys 20326 and 38696 for the root zone became trusted.
- All four responses had `status` NOERROR or NXDOMAIN with flags `qr aa rd ra`. The `www` A, SOA and `portal` queries had NOERROR; `doesnotexist` had NXDOMAIN.
- `www` returned one A record, 10.20.30.101, TTL 3600. `portal` returned a CNAME to `www.wayne-ent.internal` and that name's A record in one response (ANSWER: 2), both TTL 3600.
- AUTHORITY was 0 on the three NOERROR responses. On the NXDOMAIN response AUTHORITY was 1: the zone's SOA with TTL 300. The SOA I queried directly had TTL 3600.
- Query times were 3, 2, 3 and 0 ms.
- The Wireshark filter `dns.flags.authoritative == 1` listed four frames (2, 4, 6, 8), all from 10.20.30.10 to 10.20.30.20. Their transaction IDs, sizes and times match the four `dig` outputs (section 5.8).
- `dig` on `wayne-ws01` prints times in UTC, and `rndc status` and the journal on `oracle` are in GMT/UTC.

## 7. Analysis

- **Observed:** all four responses carry the AA flag, in `dig` and in the PCAP. **Observed:** the Wireshark AA filter matched four frames, one for each `dig` run.
- **Inferred:** every response in the capture was authoritative. The screenshot shows the filtered view only, and I did not record the total packet count, so I have not shown that no non-AA response exists in the file. A one-line check would settle it: `dns.flags.response == 1 && !dns.flags.authoritative` should match nothing.
- **Inferred:** `oracle` answered from the zone file and not from a cache. The AA flag and the record contents (10.20.30.101, the CNAME, my SOA) fit that, but I have not **proved** it. A test that would: edit a record, raise the serial, `rndc reload`, re-query, and see the new value at once with a full TTL.
- **Observed:** `ra` is set on all four responses, including authoritative ones. RFC 1035 (section 4.1.1) defines it as whether the server offers recursion. **Inferred:** `ra` describes the server's capability and says nothing about where this answer came from.
- **Observed:** `portal` returned the CNAME and its target in one response. **Inferred:** `oracle` followed the alias itself because the target is in the same zone (RFC 1034, section 3.6.2). I did not test an alias that points outside the zone.
- **Observed:** the NXDOMAIN response carried the zone SOA with TTL 300, while the SOA answer has TTL 3600. **Inferred:** BIND took 300 from the SOA minimum field, following RFC 2308. I cannot confirm that from this evidence because the minimum field is cut off in my pasted output. I will test it in the caching experiment by changing the minimum and re-querying.
- **Observed:** AUTHORITY was empty on the positive answers. **Inferred:** BIND is omitting the NS records because the query had RD set (minimal-response behaviour). I did not look up the exact 9.20 default and did not test it. A query with `+norecurse` would show whether NS records appear.
- **Observed:** the listening sockets changed from every interface to only `10.20.30.10` and `127.0.0.1` for port 53. **Inferred:** my `listen-on` and `listen-on-v6` directives caused it, because `named.conf.options` was the only file I changed between the two listings. I did not toggle one directive at a time, so this is not **proved**.
- **Observed:** the control channel stayed on `127.0.0.1:953` and `[::1]:953`. **Inferred:** `listen-on` and `listen-on-v6` do not govern it, since a separate `controls` setting does. I did not read or change that setting.
- **Observed:** each address appears twice per protocol in `ss`. **Inferred:** one listener per worker thread (`rndc status` reports 2). Not tested.
- **Observed:** the IPv6 `network unreachable` errors appear even though `listen-on-v6` is `none`. **Inferred:** `listen-on-v6` controls listening, not outgoing queries, and `oracle` has no usable IPv6 route to the root servers. I did not run `ip -6 route`. **Observed:** the root keys still became trusted within a second, so **inferred:** IPv4 priming through the NAT adapter worked. These errors do not appear on the wire, so they will not affect captures.
- **Observed:** `named-checkzone` returned OK in the same session in which the restart failed. A passing zone check therefore says nothing about the configuration files. `named-checkconf -z` checks both.
- **Observed:** the first `ss` printed nothing twice and worked on the second try. I do not know why. A lack of root privileges does not explain the first empty result, which was run with `sudo`. A timing explanation (the command ran before `named` had finished starting) fits both cases but I did not test it. I record it as unexplained.
- **Observed:** `rndc status` says `number of zones: 102 (100 automatic)`. I did not investigate what the other two zones are. Unexplained.
- **Observed:** `rndc status` says query logging is ON. I did not read `/var/log/named/query.log`, so I have not shown that the log file is being written.
- **Observed:** `watchtower` was powered off, so this capture was taken on `oracle`. This experiment therefore does not test whether `watchtower` sees DNS on port 53, and the Experiment 01 carry-forward item about that stays open.

## 8. Conclusion

`oracle` runs BIND9 as an authoritative server for `wayne-ent.internal`. Its answers to `wayne-ws01` carry the AA flag, and I confirmed that in both the `dig` output and a PCAP whose transaction IDs, sizes and timings match the terminal output. Restricting `listen-on` removed the NAT address and every IPv6 port 53 socket from the listening set. A mismatch between what `named-checkzone` and `named-checkconf` validate cost me a failed restart.

Limitations:

- Only four of the planned queries ran (A, CNAME chain, SOA, NXDOMAIN). AAAA, NS, MX and TXT are in the zone but not tested.
- Queries used UDP only. No TCP query and no REFUSED case were tested.
- The capture is from `oracle`, not `watchtower`. The total packet count in the file is unverified.
- That the answers came from zone data and not a cache is inferred, not proved.
- The negative-cache TTL source (SOA minimum) and the empty AUTHORITY section are inferred.
- I did not read `query.log`, so the query-log file is unverified.
- The exact `named-checkconf` error from the failed start was not saved.
- One client, one server, one zone, and the NAT adapter on `oracle` is still enabled.
- `oracle` now has SSH running and a VirtualBox port-forward rule (host `127.0.0.1:2222`) for transferring files. Both must be removed before Phase IV.

Next:

1. Experiment 03: recursion versus authoritative behaviour (flush, `+norecurse`, `dig +trace`, a restricted-recursion test that returns REFUSED, and a capture on `oracle`'s NAT side).
2. Experiment 04: record types and response codes (AAAA, NS, MX, TXT, REFUSED, TCP), and the `+norecurse` check of the AUTHORITY section.
3. Experiment 05: caching and TTL, including the SOA minimum test and the edit-and-reload test.
4. Read `query.log` and add it as evidence in Experiment 03 or 04.
5. Phase III: capture DNS on `watchtower` (needs a NAT adapter or another transfer route) and run the Promiscuous control test.
6. Before Phase IV: disable `oracle`'s NAT adapter, remove the port-forward rule and stop SSH.
