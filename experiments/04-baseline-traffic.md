# Experiment 04: Baseline DNS Traffic Capture and UDP/TCP Comparison

**Date:** 2026-12-07  
**Phase:** III  
**VM snapshot used:** Not recorded  
**Evidence files:** `/captures/baseline/exp4-baseline.pcap`, `/analysis/exp4-baseline-queries.tsv`

## 1. Objective

The objective of this experiment was to establish a baseline of ordinary DNS traffic between the client workstation and the BIND9 server. I verified the client's DNS resolver configuration, tested DNS queries over UDP and TCP, captured the resulting traffic on the monitoring VM, and extracted basic traffic characteristics for later comparison with benign-noisy and simulated DNS tunneling datasets.

## 2. Background

DNS queries are commonly transported over UDP port 53. DNS also supports TCP port 53, which can be explicitly selected by a client or used in circumstances such as truncated responses. The `dig` utility supports both transports: it uses UDP by default and the `+tcp` option forces TCP.

A packet capture provides a record of the traffic visible to the monitoring interface. In this experiment, I captured traffic between `wayne-ws01` and `oracle` using `tcpdump`, then used `tshark` to inspect and extract DNS information from the resulting PCAP.

A baseline represents ordinary network behaviour against which later datasets can be compared. Relevant characteristics include query volume, queried names, query-name lengths, record-type distribution, response codes, and the rate at which DNS packets are observed. These measurements provide a reference for evaluating whether unusual DNS activity can be distinguished from legitimate traffic.

## 3. Infrastructure

| Component            | Configuration                |
| -------------------- | ---------------------------- |
| Virtualization       | Oracle VirtualBox            |
| Virtual network      | Internal Network `DNS-LAB`   |
| Subnet               | `10.20.30.0/24`              |
| DNS server           | `oracle` — `10.20.30.10`     |
| Client               | `wayne-ws01` — `10.20.30.20` |
| Monitoring VM        | `watchtower` — `10.20.30.30` |
| DNS service          | BIND9 9.20                   |
| Client interface     | `enp0s3`                     |
| Monitoring interface | `eth0`                       |
| Packet capture       | `tcpdump`                    |
| Packet analysis      | `tshark`                     |

The client generated DNS requests, `oracle` handled the requests as the configured DNS server, and `watchtower` captured the traffic. The monitoring interface was configured with VirtualBox Promiscuous Mode set to Allow All.

The relevant network and BIND9 configuration files are maintained under `infrastructure/network/` and `infrastructure/bind9/`.

## 4. Methodology

### 4.1 Client resolver verification

I configured the DNS server for the client's internal interface and verified the resulting configuration.

```bash
sudo resolvectl dns enp0s3 10.20.30.10
resolvectl status
```

The resolver status showed `10.20.30.10` as the DNS server for `enp0s3`.

I then tested name resolution through the system resolver:

```bash
resolvectl query www.wayne-ent.internal
resolvectl query www.wayne-ent.internal
resolvectl query nonexistent.wayne-ent.internal
resolvectl query portal.wayne-ent.internal
```

The tests checked successful resolution, repeated resolution, a nonexistent hostname, and the CNAME record for `portal.wayne-ent.internal`.

### 4.2 DNS traffic generation

I generated ordinary DNS queries from `wayne-ws01` while capturing traffic on `watchtower`.

The following commands were used to query the configured BIND9 server directly.

**Address records:**

```bash
dig @10.20.30.10 www.wayne-ent.internal A
dig @10.20.30.10 www.wayne-ent.internal AAAA
```

**Other record types:**

```bash
dig @10.20.30.10 wayne-ent.internal NS
dig @10.20.30.10 wayne-ent.internal SOA
dig @10.20.30.10 wayne-ent.internal MX
dig @10.20.30.10 portal.wayne-ent.internal CNAME
```

**Repeated lookups:**

```bash
dig @10.20.30.10 www.wayne-ent.internal A
dig @10.20.30.10 www.wayne-ent.internal A
dig @10.20.30.10 www.wayne-ent.internal A
```

**Nonexistent hostnames:**

```bash
dig @10.20.30.10 nonexistent1.wayne-ent.internal A
dig @10.20.30.10 nonexistent2.wayne-ent.internal A
dig @10.20.30.10 nonexistent3.wayne-ent.internal A
```

**UDP and TCP comparison:**

```bash
dig @10.20.30.10 www.wayne-ent.internal A
dig +tcp @10.20.30.10 www.wayne-ent.internal A
```

The first command used the default DNS transport, while the second explicitly requested TCP.

**Repeated query burst:**

```bash
for i in {1..10}; do
    dig @10.20.30.10 www.wayne-ent.internal A
done
```

### 4.3 Packet capture

On `watchtower`, I captured DNS traffic between the client and the DNS server. The capture filter restricted the traffic to the two hosts and port 53.

```bash
sudo tcpdump -i eth0 -nn -s0 \
-w ~/exp4-baseline.pcap \
'host 10.20.30.20 and host 10.20.30.10 and port 53'
```

I stopped the capture after generating the test traffic.

### 4.4 PCAP inspection

I inspected the saved capture to verify that DNS packets were present:

```bash
tshark -r ~/exp4-baseline.pcap -Y dns
```

I counted DNS queries:

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns.flags.response == 0' | wc -l
```

I then inspected the protocol, source and destination addresses, and query names:

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns' \
-T fields \
-e frame.number \
-e frame.protocols \
-e ip.src \
-e ip.dst \
-e dns.qry.name
```

To distinguish the two DNS transports, I applied the following display filters:

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns && udp.port == 53'
```

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns && tcp.port == 53'
```

I also inspected the DNS flags:

```bash
tshark -r ~/exp4-baseline.pcap \
-Y dns \
-T fields \
-e dns.flags.response \
-e dns.flags.authoritative \
-e dns.flags.recdesired \
-e dns.flags.recavail
```

### 4.5 Query data extraction

I extracted the timestamp, source IP address, query name, and query type for each DNS request into a TSV file:

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns.flags.response == 0' \
-T fields \
-E header=y \
-E separator=/t \
-e frame.time_epoch \
-e ip.src \
-e dns.qry.name \
-e dns.qry.type \
> ~/exp4-baseline-queries.tsv
```

### 4.6 Baseline metrics

I collected the following metrics from the PCAP.

**Total DNS queries:**

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns.flags.response == 0' | wc -l
```

**Unique query names:**

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns.flags.response == 0' \
-T fields -e dns.qry.name | sort -u | wc -l
```

**Query-name lengths:**

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns.flags.response == 0' \
-T fields -e dns.qry.name |
awk '{ print length($0), $0 }' | sort -nr
```

**DNS response-code distribution:**

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns.flags.response == 1' \
-T fields -e dns.flags.rcode |
sort | uniq -c
```

**DNS query-type distribution:**

```bash
tshark -r ~/exp4-baseline.pcap \
-Y 'dns.flags.response == 0' \
-T fields -e dns.qry.type |
sort | uniq -c
```

**DNS packet activity per one-second interval:**

```bash
tshark -r ~/exp4-baseline.pcap \
-q -z io,stat,1,"COUNT(dns)dns"
```

This final command counts DNS packets per interval, including both queries and responses.

## 5. Evidence

The experiment produced two primary evidence files:

- `exp4-baseline.pcap` — packet capture containing DNS traffic between `wayne-ws01` and `oracle`.
- `exp4-baseline-queries.tsv` — extracted DNS query data containing timestamps, source IP addresses, query names, and query types.

### 5.1 Resolver verification

The output of `resolvectl status` showed the following configuration:

```text
Link 2 (enp0s3)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 10.20.30.10
     Default Route: yes
```

The resolver successfully returned the following records for `www.wayne-ent.internal`:

```text
www.wayne-ent.internal: 2001:db8:20:30::101
                        10.20.30.101
```

The nonexistent hostname returned:

```text
nonexistent.wayne-ent.internal: Name 'nonexistent.wayne-ent.internal' not found
```

The CNAME lookup returned:

```text
portal.wayne-ent.internal: 2001:db8:20:30::101
                           10.20.30.101
                           (www.wayne-ent.internal)
```

### 5.2 Transport verification

The PCAP inspection showed DNS traffic over both UDP and TCP.

The `tshark` protocol-field output identified the TCP DNS exchange in frames 28 and 30:

```text
28  eth:ethertype:ip:tcp:dns  10.20.30.20  10.20.30.10  www.wayne-ent.internal
30  eth:ethertype:ip:tcp:dns  10.20.30.10  10.20.30.20  www.wayne-ent.internal
```

The remaining displayed DNS exchanges used UDP.

### 5.3 Query and response counts

The query-count command returned:

```text
23
```

The response-code distribution was:

```text
20  0
 3  3
```

The values correspond to 20 NOERROR responses and 3 NXDOMAIN responses.

### 5.4 Unique names and query-name lengths

The unique-name count was:

```text
6
```

The query-name length output showed:

```text
31 nonexistent3.wayne-ent.internal
31 nonexistent2.wayne-ent.internal
31 nonexistent1.wayne-ent.internal
25 portal.wayne-ent.internal
22 www.wayne-ent.internal
18 wayne-ent.internal
```

The longest query names in this capture were 31 characters.

### 5.5 Query-type distribution

The query-type distribution was:

```text
18  1
 1  15
 1  2
 1  28
 1  5
 1  6
```

These numeric values represent:

| DNS type code | Record type | Query count |
| ------------: | ----------- | ----------: |
|             1 | A           |          18 |
|             2 | NS          |           1 |
|             5 | CNAME       |           1 |
|             6 | SOA         |           1 |
|            15 | MX          |           1 |
|            28 | AAAA        |           1 |

### 5.6 Packet activity

The one-second I/O statistics reported a capture duration of:

```text
Duration: 128.013353 secs
Interval:   1 secs
```

The highest observed one-second interval contained four DNS packets. This interval included both DNS requests and responses.

## 6. Observations

1. The client interface `enp0s3` was configured to use `10.20.30.10` as its DNS server.
2. The system resolver successfully resolved `www.wayne-ent.internal` and `portal.wayne-ent.internal`.
3. The system resolver returned a name-not-found result for `nonexistent.wayne-ent.internal`.
4. The PCAP contained DNS requests and responses between `10.20.30.20` and `10.20.30.10`.
5. DNS traffic was observed over both UDP and TCP.
6. The capture contained 23 DNS queries and 23 corresponding DNS responses.
7. Six unique DNS query names were observed.
8. The query-type distribution consisted of 18 A queries and one query each for AAAA, NS, SOA, MX, and CNAME.
9. The response-code distribution consisted of 20 NOERROR responses and 3 NXDOMAIN responses.
10. The longest observed query names were 31 characters.
11. The PCAP covered approximately 128 seconds of traffic.
12. The highest observed one-second interval contained four DNS packets.

## 7. Analysis

- **Observed:** The client used `10.20.30.10` as its configured DNS server, and the resolver successfully returned records from the `wayne-ent.internal` zone.
- **Observed:** Both UDP and TCP DNS exchanges were present in the PCAP. The TCP exchange was visible in frames 28 and 30.
- **Proved:** The explicit `dig +tcp` test generated DNS traffic over TCP, while the default `dig` test generated DNS traffic over UDP. The transport protocol was confirmed through packet inspection.
- **Observed:** The baseline contained a mixture of successful lookups and nonexistent-name queries. The three NXDOMAIN responses demonstrate that failed lookups were represented in the captured traffic.
- **Observed:** A queries accounted for 18 of the 23 requests. The remaining requests covered five different record types.
- **Inferred:** The repeated requests for `www.wayne-ent.internal` provide a reference for ordinary repeated-name behaviour. The query-name and record-type distributions can be compared with the later benign-noisy and tunneling datasets.
- **Inferred:** The relatively small number of unique names and the presence of repeated lookups provide a useful initial reference for measuring increases in query-name diversity during later experiments.
- **Observed:** The one-second I/O statistics counted DNS packets rather than queries alone. Consequently, the reported interval counts include both requests and responses and should not be treated as query rates.
- **Limitation:** This is a small, deliberately generated baseline from one client and a limited set of DNS names. It does not represent the full range of activity expected on a production network.
- **Limitation:** The capture does not establish how the detector will perform against legitimate high-entropy names, sustained high-volume activity, or low-and-slow DNS tunneling. Those behaviours require separate datasets and evaluation.

## 8. Conclusion

I verified that `wayne-ws01` was using the BIND9 server at `10.20.30.10`, tested DNS resolution through the system resolver, and generated DNS traffic over both UDP and TCP. I captured the traffic on `watchtower` and extracted the DNS queries into a TSV file.

The resulting baseline contains 23 DNS queries, six unique query names, six record types, and a mixture of NOERROR and NXDOMAIN responses. It provides an initial reference for ordinary DNS activity and can be used in the subsequent comparison against benign-noisy and simulated tunneling traffic.

The baseline is limited by its small size, single-client scope, and deliberately generated query set. It should therefore be treated as a laboratory reference rather than a representative production-network baseline.

The next stage is to prepare the isolated simulation environment and generate the benign-noisy and controlled tunneling datasets required to evaluate the detection logic.
