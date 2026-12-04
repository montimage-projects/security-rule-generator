# Host-tagging rule patterns

Read this in Step 3 (choose the design) and Step 5 (write the rule). A host-tagging rule pair lets one alert mark a host: the detecting property catches the attack act and tags the host it came from, and a tag property with its own id alerts on that host's later packets until the tag expires. A deployed IDS does this because the consequences of an attack (the frames an ARP MitM relays, everything an infected device sends next) carry no signature of their own. MMT rules can do it because properties in one XML file share their embedded C statics. Every excerpt below is copied from a rule that compiled with `-Werror` and passed `test_rule.sh` and `check_tags.py` on cyberlab lab captures (`examples/2026-12-04-host-tagging/`, rules 300–303); `selftest.sh` fails when an excerpt drifts from those files.

Contents: [When to use](#when-to-use-one) · [How the engine runs it](#how-the-engine-runs-it) · [Tag lifetime](#tag-lifetime) · [Bounded state](#bounded-state) · [Honest counts](#honest-counts) · [Tag by MAC](#pattern-1-tag-by-mac) · [Tag by IP](#pattern-2-tag-by-ip) · [Suricata and Snort](#suricata-and-snort) · [Testing](#testing) · [Limits](#limits)

## When to use one

Pick a host-tagging pair when the attack act is detectable but what follows it is not, and the follow-up traffic should still be flagged:

| The attack… | Key | Rules |
|---|---|---|
| relays or injects frames under another host's IP (ARP MitM, the attacker keeps poisoning) | the deviating MAC: `ethernet.*`, so ARP frames are covered | 300 (detector: rule 296's learned frame binding) + 301 (tag) |
| turns a device into a scanner or bot (Mirai scan, then brute force and later sessions) | the source IPv4 address of the detecting packet | 302 (detector: rule 263's scanner fingerprint) + 303 (tag) |

Do not use one when:

- the detector has false positives: a tag turns each of them into TAG_SECS of alerts on a benign host;
- the host identity does not hold for the tag's lifetime: an address behind NAT or a proxy, a DHCP pool that reassigns addresses quickly, a MAC seen through a router (off-subnet traffic carries the gateway's MAC, so a MAC tag there tags every routed host);
- the consumer counts every alert as an incident: tag alerts are consequences, counted under their own id (see *Honest counts*).

## How the engine runs it

Both properties are two-event `THEN` rules with `delay_max="0"` (the single-packet path, `references/learn-then-detect.md` → *How the engine runs it*), written in **one** XML file with one `<embedded_functions>` block: the detecting property's `em_` function writes the tag, the tag property's `em_` function reads it. Measured on mmt-security-tii `a78a4fd` with a probe file of three properties (`lab/mmt/engine-probe/` in the bundle), on the #95 arp-binding-baseline attack trace (200 frames, 20 ARP, 17 ARP replies):

| Question | Probe count | Finding |
|---|---|---|
| Do properties of one file share statics? | the checker found the MAC the setter stored on 76 frames | yes: one file compiles into one `.so` |
| Which runs first on a packet? | setter before checker on 17 of 17 ARP replies, never after | file order: put the detecting property first |
| Does an event naming `ip.*` run on ARP? | 180 calls on 200 frames (the 20 ARP frames missing) | no: a MAC tag property names `ethernet.*` and `meta.*` only |

`test_rule.sh --id` keeps the alerts of one property id (column 5 of the alert CSV), so each property of the file is gated on its own.

**Deployment.** The table lives in the `.so`: both properties must be verified by the same process and the same thread. mmt-probe can split rules across security threads (`security.rules-mask` in `mmt-probe.conf`); keep the pair on one thread, or the tag property reads a table the detecting property never wrote. Its `security.ignore-remain-flow` (default `true`) skips the rest of a flow after an alert, per its config comment, which would hide tagged packets of the detecting flow; neither setting was tested here.

## Tag lifetime

| Variable (`<TOPIC>`: `MACTAG` for 300/301, `IPTAG` for 302/303) | Default | Meaning |
|---|---|---|
| `MMT_SEC_<TOPIC>_TAG_SECS` | 300 | seconds a tag lives after the host's **last** detection; 0 turns tagging off |

Each detection refreshes the tag: it stores `now + TAG_SECS` and the detecting packet's index, as Suricata's `xbits:set` resets the expiry. `on_load()` reads the variable once (rule 300 with the same `em_ltd_env` reader as its learning window); a value that is not a number ≥ 0 keeps the default with a `mmt_warn`:

<!-- snippet: examples/2026-12-04-host-tagging/mmt-rules/300.mac_tag_frame_binding.xml -->
```c
	tag_secs = em_ltd_env( "MMT_SEC_MACTAG_TAG_SECS", tag_secs );
```

Expiry is tested with `TAG_SECS=3`: on the arp-tag trace the tag stops before the attacker's tail frames (11 tag alerts instead of 18), on the mirai-tag trace 74 instead of 209, and `check_tags.py` finds exactly the frames within 3 s of the last detection. 300 s is a lab choice that covers a scan followed by its brute force or a poisoning session with pauses; a deployment picks it per attack.

## Bounded state

The tag table is the same in both files except the key length (6 bytes for a MAC, 4 for an IPv4 address):

<!-- snippet: examples/2026-12-04-host-tagging/mmt-rules/300.mac_tag_frame_binding.xml -->
```c
/* Host tags and bounded state (skills/mmt-rule-generator/references/host-tagging.md). The detecting property
   writes a tag, the tag property reads it: both are in this file, so they share these statics. */
#define TAG_SLOTS 1024                       /* table slots, a power of two: fixed memory, no malloc */
#define TAG_MAX_KEYS ( TAG_SLOTS / 4 * 3 )   /* claim at most 75% of the slots, so a probe always ends on an empty slot */
#define TAG_KEY_LEN 6                       /* ethernet MAC */
static double tag_secs = 300;                /* MMT_SEC_MACTAG_TAG_SECS: how long a tag lives after its last detection */
static unsigned long tag_keys = 0;           /* slots claimed; an expired slot is reused, never emptied */
static unsigned long tag_overflow = 0;       /* tags not stored because every claimable slot held a live tag */

struct tag_slot { unsigned char used, key[TAG_KEY_LEN]; double expiry, pkt_index; };
static struct tag_slot tag_tab[TAG_SLOTS];

static inline double em_tag_now( const void *utime ){
	const struct timeval *t = (const struct timeval *) utime;
	return t->tv_sec + t->tv_usec / 1e6;
}

/* FNV-1a over the key bytes: the first slot to probe. */
static inline uint32_t em_tag_hash( const unsigned char *k ){
	uint32_t h = 2166136261u;
	size_t i;
	for( i = 0; i < TAG_KEY_LEN; i++ ){ h ^= k[i]; h *= 16777619u; }
	return h & ( TAG_SLOTS - 1 );
}

/* Tag key until now + tag_secs, as set at packet pkt_index; a key already in the table is refreshed in its
   own slot. The probe runs to the first empty slot so a key is never stored twice; a new key takes the first
   expired slot on its path (lazy expiry), else an empty slot unless TAG_MAX_KEYS slots are claimed. */
static inline void em_tag_set( const unsigned char *key, double now, double pkt_index ){
	uint32_t i = em_tag_hash( key );
	struct tag_slot *s, *reuse = NULL;
	for( ;; i = ( i + 1 ) & ( TAG_SLOTS - 1 ) ){
		s = &tag_tab[ i ];
		if( !s->used ) break;
		if( memcmp( s->key, key, TAG_KEY_LEN ) == 0 ){ reuse = s; break; }
		if( reuse == NULL && s->expiry <= now ) reuse = s;
	}
	if( reuse == NULL ){
		if( tag_keys >= TAG_MAX_KEYS ){ tag_overflow++; return; }
		reuse = s; reuse->used = 1; tag_keys++;
	}
	memcpy( reuse->key, key, TAG_KEY_LEN );
	reuse->expiry = now + tag_secs;
	reuse->pkt_index = pkt_index;
}

/* 1 when key holds a live tag set at an earlier packet. The detecting packet itself never counts: each
   detection stores its own packet index, and the detecting property runs first on a packet. */
static inline int em_tag_live( const unsigned char *key, double now, double pkt_index ){
	uint32_t i = em_tag_hash( key );
	for( ;; i = ( i + 1 ) & ( TAG_SLOTS - 1 ) ){
		const struct tag_slot *s = &tag_tab[ i ];
		if( !s->used ) return 0;
		if( memcmp( s->key, key, TAG_KEY_LEN ) == 0 ) return now < s->expiry && pkt_index > s->pkt_index;
	}
}
```

- **Fixed table, no `malloc`.** `TAG_SLOTS` (1024, a power of two) slots with linear probing; memory is `TAG_SLOTS × sizeof(struct tag_slot)` per rule file.
- **A load cap.** At most `TAG_MAX_KEYS` (75 % of the slots) are ever claimed, so every probe ends on an empty slot.
- **Lazy expiry.** No timer: a lookup treats a tag past its expiry as absent, and a new key reuses the first expired slot on its probe path. The probe still runs to the first empty slot first, so a key already in the table is refreshed in its own slot and never stored twice; a claimed slot is never emptied, so probe chains never break.
- **Full-table policy.** A new tag that finds no expired slot once `TAG_MAX_KEYS` slots are claimed is dropped and counted; `on_unload()` logs the count:

<!-- snippet: examples/2026-12-04-host-tagging/mmt-rules/300.mac_tag_frame_binding.xml -->
```c
	if( tag_overflow > 0 )
		mmt_warn( "Rule 300: tag table full, %lu tag(s) not stored (raise TAG_SLOTS)", tag_overflow );
```

- **Skipped keys.** A MAC is tagged only when the binding check returned it, which skips broadcast and multicast MACs (`mac[0] & 1`); an IPv4 tag skips `0.0.0.0`.
- **Process-global, unlocked.** As for every static table (`references/learn-then-detect.md` → *Bounded state*): run single-threaded or accept races. `test_rule.sh` starts a fresh process per pcap, so no tag carries over between traces.

## Honest counts

Tag alerts carry their own property id (301, 303), so a report counts incidents by the detector id and tagged packets by the tag id. A packet carries at most one of the two: each detection stores its packet index, and `em_tag_live` accepts only a strictly later packet. With the detecting property first in the file, that holds for every detecting packet, not only the first (measured: 0 frames with both alerts on every trace; dropping the guard puts the tag alert on all 72 detecting frames of the arp-tag trace).

## Pattern 1: tag by MAC

Rule 300 is rule 296's learn-then-detect frame binding (`references/learn-then-detect.md` → *Pattern 1*: learning window, binding table and `em_bind_check` unchanged) whose entry function tags the MAC of the deviating side. A relayed frame binds a victim's real IP to the attacker's MAC on one side, so the stored MAC is always the attacker's: `esrc` when the source binding is new, `edst` when the destination binding is new, never the victims' IPs or MACs:

<!-- snippet: examples/2026-12-04-host-tagging/mmt-rules/300.mac_tag_frame_binding.xml -->
```c
/* Rule 296's frame binding check; a deviating side tags its MAC, which em_bind_check returned as unicast. */
static inline int em_frame_binding_tag( const void *utime, double pkt_index, const void *src, const void *esrc,
		const void *dst, const void *edst ){
	int learning = em_ltd_learning( utime, pkt_index );
	int src_dev = em_bind_check( learning, src, esrc );
	int dst_dev = em_bind_check( learning, dst, edst );
	double now = em_tag_now( utime );
	if( src_dev ) em_tag_set( (const unsigned char *) esrc, now, pkt_index );
	if( dst_dev ) em_tag_set( (const unsigned char *) edst, now, pkt_index );
	return src_dev || dst_dev;
}

static inline int em_mac_tagged( const void *utime, double pkt_index, const void *esrc, const void *edst ){
	double now = em_tag_now( utime );
	return ( esrc != NULL && em_tag_live( (const unsigned char *) esrc, now, pkt_index ) )
		|| ( edst != NULL && em_tag_live( (const unsigned char *) edst, now, pkt_index ) );
}
```

Rule 301 names Ethernet fields only, so ARP frames from or to the tagged MAC alert too (an event naming `ip.*` would skip them):

<!-- snippet: examples/2026-12-04-host-tagging/mmt-rules/300.mac_tag_frame_binding.xml -->
```xml
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="301" type_property="ATTACK"
    description="Host tagging: frame from or to a MAC tagged by rule 300 (ARP MitM attacker host) before its tag expired">
    <event value="COMPUTE" event_id="1"
        description="any Ethernet frame"
        boolean_expression="(meta.packet_index &gt; 0)"/>
    <event value="COMPUTE" event_id="2"
        description="source or destination MAC holds a live tag set at an earlier packet"
        boolean_expression="(#em_mac_tagged( meta.utime, meta.packet_index, ethernet.src, ethernet.dst ) == 1)"/>
</property>
```

On the arp-tag attack trace (MitM relay, then a quiet gap and the attacker's own ARP announcement and ICMP probe): 72 detections (300) and 18 tag alerts (301), 14 of them on ARP frames from the attacker MAC — 11 forged ARP replies after the first detection and 3 gratuitous ARPs of its own binding. The bystander (`02:00:00:00:00:40`) and the victim's MAC exchange 230 frames after the first detection and none is tagged. This pattern covers non-IP traffic such as the ARP broadcasts of Kitsune's Mirai capture.

## Pattern 2: tag by IP

Rule 302 is rule 263's scanner fingerprint (SYN to 23/2323 whose sequence number equals the destination address); a match tags `ip.src`. The side is a choice: the scanning host is the one already infected (Mirai scans from infected devices), so it is the host whose later traffic Kitsune labels. Tagging `ip.dst` would tag the scanned victim instead; no knob switches it.

<!-- snippet: examples/2026-12-04-host-tagging/mmt-rules/302.ip_tag_mirai_scan.xml -->
```xml
<!-- Property 302: Mirai scanner SYN that tags its source address. Evidence: lab/mmt/cyberlab/mirai-tag/out/attack.pcap (cyberlab lab capture). -->
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="302" type_property="ATTACK"
    description="Host tagging: Mirai scan SYN with sequence number equal to the destination address; the source host is tagged">
    <event value="COMPUTE" event_id="1"
        description="SYN to port 23 or 2323"
        boolean_expression="((tcp.flags == 2) &amp;&amp; ((tcp.dest_port == 23) || (tcp.dest_port == 2323)))"/>
    <event value="COMPUTE" event_id="2"
        description="seq == destination IPv4 address; tag the source address"
        boolean_expression="(#em_scan_tag( meta.utime, meta.packet_index, tcp.seq_nb, ip.src, ip.dst ) == 1)"/>
</property>
```

<!-- snippet: examples/2026-12-04-host-tagging/mmt-rules/302.ip_tag_mirai_scan.xml -->
```c
/* Rule 263's fingerprint: tcp.seq_nb is in host order, ip.dst points to the 4 address bytes in network order.
   A match tags ip.src (never 0.0.0.0). */
static inline int em_scan_tag( const void *utime, double pkt_index, double seq, const void *src, const void *dst ){
	const unsigned char *d = (const unsigned char *) dst, *sa = (const unsigned char *) src;
	unsigned int a;
	if( d == NULL || sa == NULL ) return 0;
	a = (unsigned int) d[0] << 24 | (unsigned int) d[1] << 16 | (unsigned int) d[2] << 8 | (unsigned int) d[3];
	if( (unsigned int) seq != a ) return 0;
	if( sa[0] | sa[1] | sa[2] | sa[3] ) em_tag_set( sa, em_tag_now( utime ), pkt_index );
	return 1;
}

static inline int em_ip_tagged( const void *utime, double pkt_index, const void *src, const void *dst ){
	double now = em_tag_now( utime );
	return ( src != NULL && em_tag_live( (const unsigned char *) src, now, pkt_index ) )
		|| ( dst != NULL && em_tag_live( (const unsigned char *) dst, now, pkt_index ) );
}
```

Rule 303 checks both addresses of every IPv4 packet:

<!-- snippet: examples/2026-12-04-host-tagging/mmt-rules/302.ip_tag_mirai_scan.xml -->
```xml
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="303" type_property="ATTACK"
    description="Host tagging: IPv4 packet from or to a host tagged by rule 302 (Mirai-infected host) before its tag expired">
    <event value="COMPUTE" event_id="1"
        description="IPv4 packet between two addresses"
        boolean_expression="(ip.src != ip.dst)"/>
    <event value="COMPUTE" event_id="2"
        description="source or destination address holds a live tag set at an earlier packet"
        boolean_expression="(#em_ip_tagged( meta.utime, meta.packet_index, ip.src, ip.dst ) == 1)"/>
</property>
```

On the mirai-tag attack trace: 26 detections (302) and 209 tag alerts (303): the victim's answers to the scan, the brute force, and the infected host's later login after a quiet gap. The bystander (`198.51.100.253`) logs in before and after the attack and stays untagged (256 frames). An IP tag never sees ARP; Mirai's labelled ARP broadcasts need the MAC pattern, and a detector that tags both keys is not tested here.

## Suricata and Snort

- **Suricata 7** has host-scoped bits: `xbits:set,<name>,track ip_src,expire <s>` on the detecting rule and `xbits:isset,<name>,track ip_src` (or `ip_dst`) on a tag rule with its own sid (`suricata-rule-generator` → `references/rule-syntax.md` → *Host tagging with xbits*; sids 1095001–1095003 in the bundle). It tracks IP addresses only, so an ARP-only host cannot be tagged.
- **Snort 3** has per-flow `flowbits` only; its `tag` option logs a host's later packets but raises no alert of its own sid (`snort-rule-generator` → `references/feasibility.md` → *Known limits*).

## Testing

- **A lab with a host that keeps sending.** The trace must hold one detection followed by more traffic from the same host, a bystander that keeps talking to the same victim, and a quiet gap longer than the test TTL before the host's last frames. The bundle's `arp-tag` (the #95 `arp-binding-baseline` lab plus a bystander and a tail) and `mirai-tag` (cyberlab `mirai-telnet` plus a bystander and a later login) are built for this; each has a benign twin with the same hosts and no attack.
- **`test_rule.sh` per id.** Gate the detector and the tag property separately (`--id 300`, `--id 301`) on the attack trace, its benign twin and the attached default benign set. A tag property alerts only after a detection, so its benign gate inherits the detector's.
- **`check_tags.py`** (bundle `scripts/`) recomputes from the trace which frames the tag must cover — every frame touching the host after a detection, within TAG_SECS of the last one, detecting frames excluded — and compares them with the tag alerts; it also fails a tag alert off the host, any tagged bystander frame, and a frame with both alerts. Run it with the default TTL and with `MMT_SEC_<TOPIC>_TAG_SECS=3`.
- **Sensitivity.** Each mutation fails a check: dropping the packet-index guard (both alerts on the detecting frames), dropping the tag write (no tag alerts), ignoring the expiry (the tail tagged with TTL 3), tagging the source MAC whatever side deviated (the victim's MAC tagged, so the bystander's frames are), tagging `ip.dst` (the victim tagged).
- **`--valgrind`** on the final run.

## Limits

- IPv4 only; an IPv6 variant needs 16-byte keys (`ipv6.src`).
- One host identity per tag: a MAC tag does not follow the host to another IP and an IP tag does not follow it to another MAC.
- The full-table path (overflow) is not exercised by the bundle: each lab tags one host.
- Static state is per process and thread (see *Deployment*): a tag set in one mmt-probe thread is invisible to another.
