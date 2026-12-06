# Mechanism: ICMP echo exfiltration with hping3 (T1048.003)

**Who is who:** the exfiltrating host is the lab's `generator` service (hping3); the receiving host is the `victim` service (a Debian host whose kernel answers echo requests). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Compromised host (hping3)
  participant R as Receiver
  loop each 64-byte chunk of the file
    A->>R: ICMP echo request, data = next 64 bytes of the file
    R-->>A: echo reply (same data)
  end
```

hping3 in ICMP mode (-1) with -E <file> and -d <size> reads the next <size> bytes of the file into the data of each echo request (datafiller.c), so the file crosses the network in ping packets. Standard ping tools fill the data with a fixed pattern: iputils writes byte i at offset i after the timestamp (ping_common.c), BusyBox writes one pattern byte (default 0, ping.c), Windows sends "abcdefghijklmnopqrstuvwabcdefghi". A detector keys on echo data that matches none of those fills.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as generator (hping3 -1 -E loot.txt -d 64)
  participant R as victim
  A->>R: 30 echo requests with file data
```

## attack-xfill.pcap

```mermaid
sequenceDiagram
  participant A as generator (hping3 -1 -d 64)
  participant R as victim
  A->>R: 10 echo requests, data XXXX...
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as generator (ping, busybox ping, scapy)
  participant R as victim
  C->>R: 14 echo requests with standard fills
```

## References

- [T1048.003](https://attack.mitre.org/techniques/T1048/003/)
- [hping datafiller.c](https://github.com/antirez/hping/blob/master/datafiller.c)
- [iputils ping_common.c](https://github.com/iputils/iputils/blob/master/ping/ping_common.c)
- [BusyBox ping.c](https://github.com/mirror/busybox/blob/master/networking/ping.c)
