# Experiment 03: Recursion, Cache Behaviour and Access Control

**Date:** 2026-12-06 to 2026-12-07 (03a at 18:39 to 18:42 UTC, 03c at 19:00 to 19:04 UTC; 03b not evidenced)
**Phase:** I
**Status:** Open. 03a and 03c are documented. 03b (`dig +trace`) has no evidence yet and is marked PENDING below.
**VM snapshot used:** `oracle` in its `s1-bind-auth` state plus the Experiment 02 configuration. No new snapshot is recorded for this experiment.
**Evidence files:** `captures/experiments/exp03a-oracle-nat.pcap`, `captures/experiments/exp03a-oracle-nat.tshark.txt`, `captures/experiments/exp03a-client-oracle.pcap`, `captures/experiments/exp03b-trace-nat.pcap`, `captures/experiments/exp03c-acl.pcap`, `experiments/evidence/exp03-terminal-output.txt` (raw, unedited), `screenshots/exp03a-wireshark-nat-walk.png`, `screenshots/exp03b-trace-terminal.png`, `screenshots/exp03c-refused-vs-allowed.png`.

## 1. Objective

- **03a:** show what `oracle` does on the wire when it is asked the same question with an empty cache, with recursion requested, and again once the answer is cached.
- **03b:** show whether `dig +trace` goes through `named` or does its own iteration. (PENDING.)
- **03c:** show that the `lab-net` ACL denies a client outside it, and that restoring the configuration allows it again.

## 2. Background

- **Recursive and iterative resolution:** a client sets the RD (recursion desired) bit and expects the server to do the work. A recursive resolver then walks the hierarchy itself: root, TLD, authoritative server, following referrals (RFC 1034, section 5). The server sets RA when it offers recursion (RFC 1035, section 4.1.1).
- **`+norecurse`:** `dig` sends the query with RD cleared. A server that cannot answer from what it holds returns its closest known delegation as a referral and does not go and look (RFC 1034, section 4.3.2).
- **Caching:** a resolver stores answers for their TTL and counts the remaining TTL down. `rndc flush` empties the cache and `rndc dumpdb -cache` writes it to `/var/cache/bind/named_dump.db` (rndc manual).
- **DNSSEC bits I met:** `named` validates by default (`dnssec-validation auto`). A validated response carries the AD flag (RFC 4035, section 3.2.3). Validation needs DNSKEY records (type 48). DS records (type 43) can arrive inside a referral (RFC 4035, section 3.1.4), so a separate DS query is not always needed.
- **REFUSED and Extended DNS Errors:** rcode 5, REFUSED, is how a server says "I will not answer you" (RFC 1035, section 4.1.1). `allow-query` and `allow-recursion` are separate controls (BIND 9 ARM, `options`). EDE codes in the response add a reason: 18 is Prohibited and 20 is Not Authoritative (RFC 8914).
- **`dig +trace`:** per the `dig` manual it follows delegations from the root itself instead of asking a resolver for the final answer. I expect, but have not yet verified, that it first asks the resolver in `/etc/resolv.conf` for the root NS set. 03b is meant to test this.
- **Time:** `dig` prints `WHEN` to one-second resolution. `tshark -t ad` prints in the local time of the machine that runs `tshark`. I converted all tshark times to UTC (`23:40:59 +0500` is `18:40:59 UTC`).

References: BIND 9 Administrator Reference Manual; `rndc` and `dig` manual pages; RFC 1034; RFC 1035; RFC 4035; RFC 8914.

## 3. Infrastructure

| Host         | Role in this experiment                                                                                                                                                                                        |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `oracle`     | BIND9 9.20.24. `enp0s3` 10.20.30.10/24 (lab). `enp0s8` 10.0.3.15/24 (NAT), which carries `named`'s outgoing queries to the public hierarchy and is the capture point for 03a. Query logging ON (`rndc status`) |
| `wayne-ws01` | Client. `dig` 9.20.24, always `@10.20.30.10`. Source of the 03a queries and the 03c allowed-client control                                                                                                     |
| `watchtower` | `dig` 9.20.27 (Debian). Source of the 03c denied-client query. Planned capture point for the client leg, which was lost (7.4)                                                                                  |

Config involved: `infrastructure/bind9/named.conf.options`. The `lab-net` ACL (10.20.30.0/24 and 127.0.0.1) is referenced by both `allow-query` and `allow-recursion`, so changing the ACL changes both controls at once. I copied the file to `named.conf.options.bak` before 03c.

03a uses public lookups (`example.com`, an IANA demonstration name) through the temporary NAT adapter. This is allowed in Phases I to III (LAB_BLUEPRINT, section 6). No tunneling traffic exists yet, and the NAT adapter must be gone before Phase IV.

## 4. Methodology

Every block states where it runs. Host is Windows PowerShell. Commands are as I ran them.

### 4.1 03a: flush and cache

Guest `oracle`:

```bash
ip -br a
sudo rndc querylog on
sudo rndc status | grep -i query
sudo tcpdump -i enp0s8 -n -w ~/exp03a-oracle-nat.pcap udp port 53 or tcp port 53 &
sudo rndc flush
sudo rndc dumpdb -cache && sudo grep -c example.com /var/cache/bind/named_dump.db
```

Guest `wayne-ws01`, one query at a time:

```bash
dig @10.20.30.10 example.com A +norecurse    # (1) empty cache
dig @10.20.30.10 example.com A               # (2) recursive, first
dig @10.20.30.10 example.com A               # (3) recursive, second
dig @10.20.30.10 example.com A +norecurse    # (4) cache only
```

Guest `oracle`:

```bash
sudo rndc dumpdb -cache && sudo grep -A3 example.com /var/cache/bind/named_dump.db
```

Analysis, on the machine where I opened the PCAP (local time UTC+5):

```bash
tshark -r exp03a-oracle-nat.pcap -Y dns -t ad -T fields \
  -e frame.time -e ip.src -e ip.dst -e dns.qry.name -e dns.qry.type -e dns.flags.rcode
```

I planned a second capture on `watchtower` (`tcpdump -i eth0 ... host 10.20.30.20 and host 10.20.30.10 and port 53`) for the client-to-`oracle` leg. It is not available (7.4).

### 4.2 03b:

Guest `oracle`:

```bash
date -u
cat /etc/resolv.conf
resolvectl status
sudo rndc flush
sudo tcpdump -i enp0s8 -n -w /tmp/exp03b-trace-nat.pcap udp port 53 or tcp port 53 &
date -u
dig +trace example.com
sudo kill %1
sudo grep -c example.com /var/log/named/query.log
sudo grep example.com /var/log/named/query.log
sudo rndc dumpdb -cache && sudo grep -c example.com /var/cache/bind/named_dump.db
```

### 4.3 03c: ACL enforcement

Guest `oracle`:

```bash
sudo cp /etc/bind/named.conf.options /etc/bind/named.conf.options.bak
sudo grep -n -B1 -A4 "acl\|allow-" /etc/bind/named.conf.options
# edit the lab-net ACL so it holds only 10.20.30.20 and 127.0.0.1
sudo named-checkconf && sudo rndc reconfig
sudo journalctl -u named -n 20 --no-pager
```

Guest `watchtower` (10.20.30.30, now outside the ACL) and guest `wayne-ws01` (10.20.30.20, inside):

```bash
dig @10.20.30.10 www.wayne-ent.internal A    # watchtower
dig @10.20.30.10 example.com                 # wayne-ws01
```

Revert, Guest `oracle`:

```bash
sudo cp /etc/bind/named.conf.options.bak /etc/bind/named.conf.options
sudo named-checkconf && sudo rndc reconfig
diff /etc/bind/named.conf.options /etc/bind/named.conf.options.bak && echo identical
```

Guest `watchtower`:

```bash
dig @10.20.30.10 www.wayne-ent.internal A
```

## 5. Evidence

### 5.0 Evidence status

| Item                                                                                                               | Status                |
| ------------------------------------------------------------------------------------------------------------------ | --------------------- |
| 03a: four `dig` outputs, `dumpdb` before and after, `tshark` summary of `exp03a-oracle-nat.pcap`                   | Captured (5.1 to 5.3) |
| 03a: client-leg PCAP from `watchtower`, `query.log` lines, `date -u` per query, capture stop time, packet count    | **Not captured**      |
| 03c: ACL before, `dig` outputs, revert `diff`, post-revert `dig`                                                   | Captured (5.5)        |
| 03c: the edited ACL text, `denied` log lines, PCAP, `example.com` from `watchtower`, a cached versus uncached name | **Not captured**      |

### 5.1 03a: `oracle` before the queries

```
bizkit@oracle:~$ ip -br a
lo               UNKNOWN        127.0.0.1/8 ::1/128
enp0s3           UP             10.20.30.10/24 fe80::a00:27ff:fee8:1069/64
enp0s8           UP             10.0.3.15/24 metric 100 fd17:625c:f037:3:a00:27ff:fe7f:da28/64 fe80::a00:27ff:fe7f:da2
bizkit@oracle:~$ sudo rndc querylog on
bizkit@oracle:~$ sudo rndc status | grep -i query
query logging is ON
bizkit@oracle:~$ sudo tcpdump -i enp0s8 -n -w ~/exp03a-oracle-nat.pcap udp port 53 or tcp port 53 &
[1] 1583
tcpdump: listening on enp0s8, link-type EN10MB (Ethernet), snapshot length 262144 bytes
bizkit@oracle:~$ sudo rndc flush
bizkit@oracle:~$ sudo rndc dumpdb -cache && sudo grep -c example.com /var/cache/bind/named_dump.db
0
```

(The last `ip -br a` line is truncated in my copy.)

### 5.2 03a: the four queries from `wayne-ws01`

Query (1), `+norecurse`:

```
$ dig @10.20.30.10 example.com A +norecurse
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 example.com A +norecurse
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 3009
;; flags: qr ra; QUERY: 1, ANSWER: 0, AUTHORITY: 13, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 9c0d42a33e41e31e010000006b15abdf61482beac4b9780c (good)
;; QUESTION SECTION:
;example.com.                   IN      A

;; AUTHORITY SECTION:
.                       3600000 IN      NS      B.ROOT-SERVERS.NET.
.                       3600000 IN      NS      F.ROOT-SERVERS.NET.
.                       3600000 IN      NS      D.ROOT-SERVERS.NET.
.                       3600000 IN      NS      J.ROOT-SERVERS.NET.
.                       3600000 IN      NS      L.ROOT-SERVERS.NET.
.                       3600000 IN      NS      A.ROOT-SERVERS.NET.
.                       3600000 IN      NS      G.ROOT-SERVERS.NET.
.                       3600000 IN      NS      E.ROOT-SERVERS.NET.
.                       3600000 IN      NS      C.ROOT-SERVERS.NET.
.                       3600000 IN      NS      I.ROOT-SERVERS.NET.
.                       3600000 IN      NS      H.ROOT-SERVERS.NET.
.                       3600000 IN      NS      K.ROOT-SERVERS.NET.
.                       3600000 IN      NS      M.ROOT-SERVERS.NET.

;; Query time: 25 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 18:39:26 UTC 2026
;; MSG SIZE  rcvd: 279
```

Query (2), recursive:

```
$ dig @10.20.30.10 example.com A
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 example.com A
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 61869
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 1c9ab9b5854fac96010000006b15ac3c90ec5b4718552eab (good)
;; QUESTION SECTION:
;example.com.                   IN      A

;; Query time: 1103 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 18:40:59 UTC 2026
;; MSG SIZE  rcvd: 68
```

Query (3), recursive again:

```
$ dig @10.20.30.10 example.com A
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 example.com A
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 26815
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 226bff4897212173010000006b15ac5db959cc11a143248f (good)
;; QUESTION SECTION:
;example.com.                   IN      A

;; ANSWER SECTION:
example.com.            300     IN      A       104.20.23.154
example.com.            300     IN      A       172.66.147.243

;; Query time: 2299 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 18:41:32 UTC 2026
;; MSG SIZE  rcvd: 100
```

Query (4), `+norecurse`:

```
$ dig @10.20.30.10 example.com A +norecurse
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 example.com A +norecurse
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 45969
;; flags: qr ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 5ad6f8b2a015d33b010000006b15ac740deac35c6bebeaf8 (good)
;; QUESTION SECTION:
;example.com.                   IN      A

;; ANSWER SECTION:
example.com.            277     IN      A       104.20.23.154
example.com.            277     IN      A       172.66.147.243

;; Query time: 3 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 18:41:55 UTC 2026
;; MSG SIZE  rcvd: 100
```

Summary of the four:

| #   | `WHEN` (UTC) | Query        | status   | flags         | ANSWER / AUTHORITY | Query time |
| --- | ------------ | ------------ | -------- | ------------- | ------------------ | ---------- |
| 1   | 18:39:26     | `+norecurse` | NOERROR  | `qr ra`       | 0 / 13             | 25 ms      |
| 2   | 18:40:59     | recursive    | SERVFAIL | `qr rd ra`    | 0 / 0              | 1103 ms    |
| 3   | 18:41:32     | recursive    | NOERROR  | `qr rd ra ad` | 2 / 0              | 2299 ms    |
| 4   | 18:41:55     | `+norecurse` | NOERROR  | `qr ra ad`    | 2 / 0              | 3 ms       |

### 5.3 03a: cache dump after the queries, and the PCAP

`oracle`, after query (4). The time of the dump was not recorded. `grep -A3` cut the output, so only one of the two A records is shown:

```
bizkit@oracle:~$ sudo rndc dumpdb -cache && sudo grep -A3 example.com /var/cache/bind/named_dump.db
example.com.            172708  NS      hera.ns.cloudflare.com.
                        172708  NS      elliott.ns.cloudflare.com.
; secure
                        210     A       104.20.23.154
--
                                20261207194133 20261205174133 34505 example.com.
                                4nJ1JTXwfRQKSLX0HfmKMW0kfWN5el1qg+gP
                                mY/wjml4g9+QI7Maf1akMnLxYBcAN0XQb/1z
                                Ng7vte0POkFGiA== )
--
                                20270112174651 20261112174651 2371 example.com.
                                8dLikmxM6ld98vr7ZoGrTZt6NagiTvHwV1b0
                                BtanS6aXLZzYOrCkzTvG0ab6f1vmEr2ELS6E
                                HUj1yMWd11KzOQ== )
```

`tshark` on `exp03a-oracle-nat.pcap` (command in 4.1, full verbatim output in `captures/experiments/exp03a-oracle-nat.tshark.txt`). The file has 116 DNS rows. Times below are converted to UTC. Two response rows in the pasted output read `com 20` and `net 20`, where I expect type `2` and rcode `0`. I read them that way, because the paste appears to have lost a tab. I will regenerate the output with `-E separator=,`.

**Rows with IPv4 addresses (32 of 116, 16 queries and 16 responses):**

| Time (UTC)                | Source          | Destination     | Name                        | Type   | rcode |
| ------------------------- | --------------- | --------------- | --------------------------- | ------ | ----- |
| 18:40:59.215              | 10.0.3.15       | 192.112.36.4    | `.`                         | NS     |       |
| 18:40:59.216              | 10.0.3.15       | 199.7.83.42     | `com`                       | NS     |       |
| 18:40:59.338              | 199.7.83.42     | 10.0.3.15       | `com`                       | NS     | 0     |
| 18:40:59.355              | 10.0.3.15       | 192.112.36.4    | `net`                       | NS     |       |
| 18:40:59.514              | 192.112.36.4    | 10.0.3.15       | `.`                         | NS     | 0     |
| 18:40:59.517              | 10.0.3.15       | 199.7.91.13     | `.`                         | DNSKEY |       |
| 18:40:59.751              | 192.112.36.4    | 10.0.3.15       | `net`                       | NS     | 0     |
| 18:40:59.751              | 199.7.91.13     | 10.0.3.15       | `.`                         | DNSKEY | 0     |
| 18:40:59.798              | 10.0.3.15       | 192.55.83.30    | `gtld-servers.net`          | NS     |       |
| 18:41:00.029              | 192.55.83.30    | 10.0.3.15       | `gtld-servers.net`          | NS     | 0     |
| 18:41:00.044              | 10.0.3.15       | 192.33.14.30    | `nstld.com`                 | NS     |       |
| 18:41:00.226              | 192.33.14.30    | 10.0.3.15       | `nstld.com`                 | NS     | 0     |
| _(no packets for 30.7 s)_ |                 |                 |                             |        |       |
| 18:41:30.943              | 10.0.3.15       | 192.48.79.30    | `example.com`               | A      |       |
| 18:41:31.572              | 192.48.79.30    | 10.0.3.15       | `example.com`               | A      | 0     |
| 18:41:31.581              | 10.0.3.15       | 192.31.80.30    | `cloudflare.com`            | NS     |       |
| 18:41:31.924              | 192.31.80.30    | 10.0.3.15       | `cloudflare.com`            | NS     | 0     |
| 18:41:31.949              | 10.0.3.15       | 162.159.5.6     | `ns.cloudflare.com`         | NS     |       |
| 18:41:32.339              | 162.159.5.6     | 10.0.3.15       | `ns.cloudflare.com`         | NS     | 0     |
| 18:41:32.348              | 10.0.3.15       | 162.159.2.9     | `hera.ns.cloudflare.com`    | A      |       |
| 18:41:32.348              | 10.0.3.15       | 162.159.2.9     | `hera.ns.cloudflare.com`    | AAAA   |       |
| 18:41:32.351              | 10.0.3.15       | 162.159.2.9     | `elliott.ns.cloudflare.com` | A      |       |
| 18:41:32.351              | 10.0.3.15       | 162.159.2.9     | `elliott.ns.cloudflare.com` | AAAA   |       |
| 18:41:32.967              | 162.159.2.9     | 10.0.3.15       | `hera.ns.cloudflare.com`    | AAAA   | 0     |
| 18:41:32.967              | 162.159.2.9     | 10.0.3.15       | `hera.ns.cloudflare.com`    | A      | 0     |
| 18:41:32.967              | 162.159.2.9     | 10.0.3.15       | `elliott.ns.cloudflare.com` | AAAA   | 0     |
| 18:41:32.967              | 162.159.2.9     | 10.0.3.15       | `elliott.ns.cloudflare.com` | A      | 0     |
| 18:41:32.980              | 10.0.3.15       | 108.162.192.162 | `example.com`               | A      |       |
| 18:41:33.068              | 108.162.192.162 | 10.0.3.15       | `example.com`               | A      | 0     |
| 18:41:33.073              | 10.0.3.15       | 108.162.195.228 | `example.com`               | DNSKEY |       |
| 18:41:33.105              | 108.162.195.228 | 10.0.3.15       | `example.com`               | DNSKEY | 0     |
| 18:41:33.108              | 10.0.3.15       | 192.12.94.30    | `com`                       | DNSKEY |       |
| 18:41:33.270              | 192.12.94.30    | 10.0.3.15       | `com`                       | DNSKEY | 0     |

**Rows without IPv4 addresses (84 of 116):** `ip.src` and `ip.dst` are empty, `rcode` is empty (so all are queries), and no response row exists for any of them. They come in bursts just before the IPv4 query for the same name:

| Name (type)                                      | Rows    | Time window (UTC)                                |
| ------------------------------------------------ | ------- | ------------------------------------------------ |
| `.` NS and `com` NS (alternating)                | 13 + 13 | 18:40:59.176 to .214                             |
| `net` NS                                         | 3       | 18:40:59.346 to .353                             |
| `gtld-servers.net` NS                            | 13      | 18:40:59.767 to .796                             |
| `nstld.com` NS                                   | 3       | 18:41:00.036 to .042                             |
| `av1` to `av4.nstld.com` (A, AAAA)               | 13      | 18:41:00.249 to .257                             |
| `example.com` A, DNSKEY                          | 8       | 18:41:30.941; 18:41:32.969 to .979; 18:41:33.070 |
| `ns.cloudflare.com` NS                           | 10      | 18:41:31.927 to .949                             |
| `hera` and `elliott.ns.cloudflare.com` (A, AAAA) | 8       | 18:41:32.343 to .348                             |

Other facts from the 116 rows: no row has type 43 (DS). No row has a name other than those above. Nothing in the first 70 rows (18:40:59 to 18:41:00) names `example.com`. Nothing appears after 18:41:33.270.

### 5.4 03a: ground truth for the capture

| Field                      | Value                                                                                |
| -------------------------- | ------------------------------------------------------------------------------------ |
| Purpose                    | Observe `oracle`'s own resolution on the NAT side. No tunneling or synthetic data    |
| Capture point              | `oracle`, `enp0s8`, filter `udp port 53 or tcp port 53`, started before `rndc flush` |
| Queries sent by the client | 4 (table in 5.2, times from `dig`)                                                   |
| First and last DNS packet  | 18:40:59.176 and 18:41:33.270 UTC                                                    |
| Capture stop time          | Not recorded (the job was in the background and I did not record its end)            |
| Total packets, SHA-256     | Not recorded. To do: `capinfos`, `sha256sum`                                         |

### 5.5 03c: ACL enforcement

ACL before (`oracle`). The line numbers differ from the copy in the repository, see 7.5:

```
bizkit@oracle:~$ sudo cp /etc/bind/named.conf.options /etc/bind/named.conf.options.bak
bizkit@oracle:~$ sudo grep -n -B1 -A4 "acl\|allow-" /etc/bind/named.conf.options
1:acl "lab-net" {
2-      10.20.30.0/24;
3-      127.0.0.1;
4-};
5-
--
11-
12:     allow-query { lab-net; };
13-
14-     recursion yes;
15:     allow-recursion { lab-net; };
16-
17:     allow-transfer { none; };
18-
19:     dnssec-validation auto;
20-
21:     querylog yes;
```

I then edited the ACL (the edited text was not captured). Then:

```
bizkit@oracle:~$ sudo named-checkconf && sudo rndc reconfig
bizkit@oracle:~$ sudo journalctl -u named -n 20 --no-pager
Dec 06 19:00:12 oracle named[806]: network unreachable resolving './DNSKEY/IN': 2001:500:12::d0d#53
Dec 06 19:00:12 oracle named[806]: network unreachable resolving './NS/IN': 2001:500:12::d0d#53
Dec 06 19:00:12 oracle named[806]: network unreachable resolving './DNSKEY/IN': 2001:7fe::53#53
Dec 06 19:00:12 oracle named[806]: network unreachable resolving './NS/IN': 2001:7fe::53#53
(14 similar lines omitted: 18 `network unreachable` lines in total, differing in the root-server address)
Dec 06 19:00:12 oracle named[806]: managed-keys-zone: Key 20326 for zone . is now trusted (acceptance timer complete)
Dec 06 19:00:12 oracle named[806]: managed-keys-zone: Key 38696 for zone . is now trusted (acceptance timer complete)
```

Denied client, `watchtower`:

```
┌──(kali㉿kali)-[~]
└─$ dig @10.20.30.10 www.wayne-ent.internal A
; <<>> DiG 9.20.27-2-Debian <<>> @10.20.30.10 www.wayne-ent.internal A
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 14016
;; flags: qr rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
;; WARNING: recursion requested but not available

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 94b24096cc23fed3010000006b15b0fd8b060df33d23d421 (good)
; EDE: 18 (Prohibited)
; EDE: 20 (Not Authoritative): (recursion disabled)
;; QUESTION SECTION:
;www.wayne-ent.internal.                IN      A

;; Query time: 4 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Mon Dec 07 00:01:15 PKT 2026
;; MSG SIZE  rcvd: 109
```

Allowed client, `wayne-ws01`:

```
bizkit@wayne-ws01:~$ dig @10.20.30.10 example.com
; <<>> DiG 9.20.24-1ubuntu0.5-Ubuntu <<>> @10.20.30.10 example.com
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 35490
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: dba4013ce451cea3010000006b15b0fbc16805168d3c97c6 (good)
;; QUESTION SECTION:
;example.com.                   IN      A

;; Query time: 2325 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Sun Dec 06 19:01:14 UTC 2026
;; MSG SIZE  rcvd: 68
```

Revert, `oracle`, then `watchtower`:

```
bizkit@oracle:~$ sudo cp /etc/bind/named.conf.options.bak /etc/bind/named.conf.options
bizkit@oracle:~$ sudo named-checkconf && sudo rndc reconfig
bizkit@oracle:~$ diff /etc/bind/named.conf.options /etc/bind/named.conf.options.bak && echo identical
identical
```

```
└─$ dig @10.20.30.10 www.wayne-ent.internal A
; <<>> DiG 9.20.27-2-Debian <<>> @10.20.30.10 www.wayne-ent.internal A
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 22594
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 8d238e6868ff6a45010000006b15b1791a57b9757d2bd6d9 (good)
;; QUESTION SECTION:
;www.wayne-ent.internal.                IN      A

;; ANSWER SECTION:
www.wayne-ent.internal. 3600    IN      A       10.20.30.101

;; Query time: 4 msec
;; SERVER: 10.20.30.10#53(10.20.30.10) (UDP)
;; WHEN: Mon Dec 07 00:03:19 PKT 2026
;; MSG SIZE  rcvd: 95
```

| Event                                     | Host         | `WHEN` (UTC)            | Result             |
| ----------------------------------------- | ------------ | ----------------------- | ------------------ |
| Shrunk ACL, `www.wayne-ent.internal`      | `watchtower` | 19:01:15 (00:01:15 PKT) | REFUSED            |
| Shrunk ACL, `example.com`                 | `wayne-ws01` | 19:01:14                | SERVFAIL, `ra` set |
| Restored config, `www.wayne-ent.internal` | `watchtower` | 19:03:19 (00:03:19 PKT) | NOERROR, `aa`      |

### 5.6 Screenshots

- 03a: `screenshots/exp03a-wireshark-nat-walk.png`
- 03b: `screenshots/exp03b-trace-terminal.png` (PENDING)
- 03c: `screenshots/exp03c-refused-vs-allowed.png`

### 5.7 03b evidence

See exp03b-trace-nat.pcap in /captures/experiments/

## 6. Observations

**03a**

- After `rndc flush`, `grep -c example.com` on the cache dump returned 0.
- Query (1) (`+norecurse`) returned NOERROR with flags `qr ra`, no answer and 13 root NS records in AUTHORITY with TTL 3600000, in 25 ms. The RD and AA bits were not set. The capture holds no DNS packet before 18:40:59, so none for query (1) at 18:39:26.
- Query (2) returned SERVFAIL after 1103 ms. The 70 DNS rows from 18:40:59.18 to 18:41:00.26 name only `.`, `com`, `net`, `gtld-servers.net`, `nstld.com` and `av1` to `av4.nstld.com`. None names `example.com`. The 12 IPv4 rows in that period are 6 queries (NS for `.`, `com`, `net`, `gtld-servers.net`, `nstld.com`, and DNSKEY for `.`) and 6 responses with rcode 0. The other 58 rows are queries with no IPv4 addresses.
- The capture holds no packet for 30.7 s after 18:41:00.26.
- Query (3) returned NOERROR with `ad`, two A records (104.20.23.154 and 172.66.147.243, TTL 300), in 2299 ms. In the PCAP, the 46 rows from 18:41:30.94 to 18:41:33.27 include 10 IPv4 queries, each answered with rcode 0. The walk goes `.com` server (192.48.79.30), `cloudflare.com` NS, `ns.cloudflare.com` NS, address lookups for `hera` and `elliott`, `example.com` A at a Cloudflare server (108.162.192.162), and DNSKEY for `example.com` and `com`. No root-server address appears in this period. 26 further rows are queries with no IPv4 addresses.
- No row in the capture is type 43 (DS).
- Query (4) (`+norecurse`) returned NOERROR with `qr ra ad`, the same two records with TTL 277, in 3 ms. The capture has no row at or after 18:41:55.
- The TTL fell from 300 to 277, which is 23. The `WHEN` times of queries (3) and (4) differ by 23 s.
- The cache dump lists `example.com` NS with TTL 172708, the A record with TTL 210, and the marker `; secure`.
- 84 of the 116 DNS rows have empty `ip.src` and `ip.dst`. All are queries without a matching response row. The root and `gtld-servers.net` bursts hold 13 rows each.
- `dig` on `wayne-ws01` prints UTC. `tshark -t ad` printed `+0500`.

**03c**

- Under the original config, `allow-query` and `allow-recursion` both name `lab-net`, which is 10.20.30.0/24 plus 127.0.0.1.
- `named-checkconf` and `rndc reconfig` printed nothing, both times. The journal tail after the first reconfig holds 18 `network unreachable` lines and 2 `managed-keys-zone` lines, all stamped 19:00:12, and no line about a denied query.
- `watchtower` got REFUSED with flags `qr rd`, no `ra`, the warning `recursion requested but not available`, `EDE: 18 (Prohibited)` and `EDE: 20 (Not Authoritative): (recursion disabled)`, in 4 ms. The query was for `www.wayne-ent.internal`.
- `wayne-ws01` got SERVFAIL with `qr rd ra` for `example.com` in 2325 ms, within about a second of the `watchtower` query.
- After I restored the file, `diff` against the backup printed `identical`, and `watchtower` got NOERROR with `qr aa rd ra` and the A record 10.20.30.101 for the same name, in 4 ms.
- `dig` on `watchtower` prints PKT. On `oracle` and `wayne-ws01` it prints UTC.
- I did not query `example.com` from `watchtower`, and I did not query a cached name against the shrunk ACL.

## 7. Analysis

### 7.1 03a: cache and the walk

- **Observed:** query (1) returned a referral to the root servers and caused no upstream packets. **Inferred:** the root NS set came from `named`'s built-in root hints, because TTL 3600000 is unlike a cached TTL, but I did not check this.
- **Observed:** query (4) was answered in 3 ms with a TTL that had counted down in step with the clock (23 TTL, 23 s), the cache dump holds the record, and the capture shows no packet at 18:41:55. **Inferred:** query (4) was answered from cache. It is not **proved**: I have not flushed again and shown the walk return, and the capture stop time is not recorded, so the missing packets at 18:41:55 carry little weight alone.
- **Observed:** the 23 s match between TTL and `WHEN` and the cache entry (A 210 and NS 172708 imply 90 s and, if the original NS TTL was 172800, 92 s since caching) agree with each other. **Inferred:** both measure time since the record entered the cache.
- **Observed:** query (2) failed with SERVFAIL before any `example.com` question went upstream, and none went upstream in the 30 s after. **Unexplained:** why. A cold start (priming, DNSSEC key fetches, failed IPv6 attempts) is a hypothesis I have not tested. I will not call it a cause.
- **Observed:** query (3) was not a warm query, despite my plan to call it one. Its walk starts at a `.com` server and has no root queries. **Inferred:** it reused delegation data that query (2) had put in the cache. I did not dump the cache between (2) and (3).
- **Observed:** `ad` is set on (3) and (4), the cache entry is marked `; secure`, and DNSKEY queries for `.`, `com` and `example.com` appear. **Inferred:** `named` validated the answer. **Observed:** no DS query appears, although I expected one. **Inferred:** the DS records arrived inside referral responses (RFC 4035, section 3.1.4). I did not decode the responses to confirm this.
- **Observed:** 84 queries have no IPv4 addresses and no responses. **Inferred:** they are IPv6 queries (`ip.src` holds IPv4 only), because they come in bursts of 13 for `.` and for `gtld-servers.net` just before the IPv4 query for the same name, and the journal logs `network unreachable` for IPv6 root addresses. I have not shown this with `ipv6.dst`. **Unexplained:** how packets can appear in the capture when `named` logs the network as unreachable.
- **Observed:** `dig` `WHEN` and PCAP times fit to within a second, but I cannot tell the exact offset between the two VM clocks. I matched queries to packets by order and content.

### 7.3 03c: ACL

- **Observed:** with the shrunk config, `watchtower` was refused, and `wayne-ws01` was not refused, within about a second. **Inferred:** `wayne-ws01` passed the ACL, because REFUSED is the denial signal and it received SERVFAIL with `ra`, so recursion was attempted.
- **Proved (narrowly):** the `lab-net` setting decides whether `oracle` answers `watchtower` for `www.wayne-ent.internal`. The same client sent the same query, got REFUSED under the shrunk config and NOERROR with `aa` once the restored file matched the backup (`diff` identical). Limits: one query pair, the shrunk file text was not captured, and no PCAP exists.
- **Observed:** an authoritative name was refused to a client outside the ACL. **Observed:** `allow-query { lab-net; }` is in the file, so this follows from the config. Zone data is not readable from outside `lab-net`, which is acceptable for an internal-only zone.
- **Observed:** the response carries both EDE 18 and EDE 20. **Inferred:** EDE 18 comes from `allow-query` and EDE 20 from the recursion check. This test cannot tell which directive produced the REFUSED, because both name `lab-net`. I would need different ACLs on the two directives to separate them.
- **Observed:** the allowed-client control returned SERVFAIL, not a successful answer. So the control shows "not refused" and does not show "resolves correctly". This is the second time a first recursive query for `example.com` after an empty or expired cache returned SERVFAIL (03a query 2 is the first). The A record had expired and a reconfig had run. Two data points are not a pattern. **Unexplained.**
- **Not tested:** whether the ACL applies to a cached name, whether `example.com` is refused to `watchtower`, and whether `named` writes denied queries to the journal. The journal tail was read before any denied query was sent.

### 7.4 Repository and process notes

- **Observed:** line numbers in the 03c `grep` (`acl` at line 1, `allow-query` at line 12) differ from `infrastructure/bind9/named.conf.options` in the repository (`acl` at line 4, `allow-query` at line 17). **Inferred:** the repository copy is annotated with comments that the live file lacks. I will compare the two with `diff`.
- I used `tshark -t ad`, which prints local time and cost me a manual conversion. I will use `-t ud` for UTC from now on.

## 8. Conclusion

`oracle` as a recursive resolver walks the public hierarchy over its NAT adapter, returns the AD flag after fetching DNSKEY records (so I infer it validates), caches the result with a decreasing TTL, and refuses a client outside `lab-net`. In the PCAP I saw the walk for `example.com`: a `.com` server, the Cloudflare name servers, the A record and the DNSKEY queries. A `+norecurse` query gives a root referral on an empty cache and a cached answer afterwards, and the cached answer's TTL tracked the clock. The `lab-net` change moved `watchtower` from NOERROR to REFUSED and back.

Limitations:

- The first recursive query on a cold or expired cache returned SERVFAIL twice, and I do not know why. This matters, because a flaky resolver will distort the Phase III baseline.
- "Answered from cache" for query (4) is inferred, not proved, and the capture stop time is not recorded.
- No client-leg PCAP exists (03a and 03c), no `query.log` evidence, and no `denied` log lines.
- The shrunk ACL text is not captured, and the test cannot separate `allow-query` from `allow-recursion`.
- The 84 queries without IPv4 addresses are only inferred to be IPv6.
- Pre-flight clock and timezone checks were not captured.
- The NAT adapter on `oracle` is still enabled, and so is its SSH port-forward.

Next:

1. Prove the cache origin: flush, query with `+norecurse` (expect a root referral again), recursive query, `+norecurse` again.
2. Investigate the first-query SERVFAIL: repeat flush and cold query several times, enable the `resolver` and `dnssec` log categories, and compare with `named` set to IPv4 only.
3. Re-run `tshark` on the PCAP with `-t ud`, `-E separator=,` and the IPv6 fields. Record `capinfos` and SHA-256.
4. In Experiment 04, give `allow-query` and `allow-recursion` different ACLs to separate the two, test a cached name, capture on `watchtower`, and read `query.log` and the `denied` lines.
5. Phase III: add the temporary NAT adapter and SSH forward on `watchtower` for moving PCAPs, then remove it before Phase IV.
