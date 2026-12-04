# Learn-then-detect rule patterns

Read this in Step 3 (choose the design) and Step 5 (write the rule). A learn-then-detect rule learns what the network does during a learning window at the start of the trace, then alerts on a deviation from it. MMT rules can do this because embedded C keeps static state across packets (`references/rule-syntax.md` → *Embedded functions*). Every excerpt below is copied from a rule that compiled with `-Werror` and passed `test_rule.sh` on cyberlab lab captures (`examples/2026-12-04-learn-then-detect/`, rules 295–299); `selftest.sh` fails when an excerpt drifts from those files.

Contents: [When to use](#when-to-use-one) · [How the engine runs it](#how-the-engine-runs-it) · [Learning window](#the-learning-window) · [Bounded state](#bounded-state) · [IP–MAC binding](#pattern-1-ipmac-binding) · [New peer / new port](#pattern-2-new-peer-and-new-port) · [Rate baseline](#pattern-3-per-host-rate-baseline) · [Testing](#testing) · [Limits](#limits-and-scaling)

## When to use one

Pick a learn-then-detect pattern when the attack is visible only **relative to this network**: nothing in a single packet is wrong, but the packet contradicts what the hosts did before.

| The attack… | Pattern | Rule |
|---|---|---|
| rebinds an IP to another MAC (ARP poisoning, MitM relay) | IP–MAC binding | 295 (ARP sender fields), 296 (IPv4 frames, both directions) |
| makes a host talk to a host it never talked to (lateral movement, host sweep) | new peer | 297 |
| uses a service port nobody used before (backdoor, port probe) | new port | 298 |
| makes one host far busier than it was (flood, brute force, a bot starting) | per-host rate baseline | 299 |

Do not use one when:

- a static signature exists (a payload, a field value, a fixed threshold that holds on every network): it needs no warm-up and has no learning-time blind spot;
- the trace has no benign lead-in at least as long as the window: the rule learns the attack as normal, or never leaves learning;
- the deployment cannot accept state that never resets: the baseline is frozen at the end of the window for the life of the process.

Snort 3 and Suricata 7 rules cannot learn a baseline from the trace itself (their `references/feasibility.md`); this is an MMT-only design.

## How the engine runs it

Write every learn-then-detect rule as a **two-event `THEN` with `delay_max="0"`**: event 1 is the context (`(tcp.flags == 2)`, an ARP opcode), event 2 calls the `em_` function that learns or checks. The engine runs such a rule on its single-packet path (`src/lib/rule_verif_engine.c` picks `_process_single_packet` when `fsm_is_verifying_single_packet()` in `src/lib/mmt_fsm.c` holds: two events, zero delay): event 2 is evaluated once, on the same packet, and only when event 1 matched. Measured on mmt-security-tii `a78a4fd` with a probe rule that counts its calls (`lab/mmt/engine-probe/` in the bundle), on the arp-binding-baseline attack trace (91 packets to UDP port 5000):

| Rule | event-1 calls | event-2 `em_` calls |
|---|---|---|
| `delay_max="0"` | 91 | 91 (once per packet) |
| `delay_max="1"` | 91 | 346 (once per pending instance) |

So never put a learning `em_` in a rule with `delay_max > 0`: it learns each packet several times. The generated C keeps the expression's `&&` order and short-circuits, so an `em_` written last in an `&&` chain runs only on packets the earlier conjuncts accept. The implicit filter applies too: the rule runs only on packets that carry every attribute either event names.

## The learning window

| Variable (`<TOPIC>` per rule: `ARPBIND`, `IPMAC`, `NEWPEER`, `NEWPORT`, `HOSTRATE`) | Default | Meaning |
|---|---|---|
| `MMT_SEC_<TOPIC>_LEARN_MODE` | `secs` | `secs`: the window is time; `pkts`: the window is a packet count |
| `MMT_SEC_<TOPIC>_LEARN_SECS` | 8 | seconds after the first packet the rule evaluates |
| `MMT_SEC_<TOPIC>_LEARN_PKTS` | 10000 | the first N packets of the trace, counted by `meta.packet_index` (every packet, whatever the rule filters) |

`on_load()` reads them once and logs the window with `mmt_info`; a value that is not a number ≥ 0 keeps the default with a `mmt_warn`. The 8 s default is the benign lead-in the cyberlab baseline labs declare; a deployment sets hours or days. Both modes are tested: `LEARN_MODE=pkts` with 60 packets (ARP lab) or 200 packets (HTTP labs) gives the same alerts as the 8 s window. `test_rule.sh` passes the environment through, so `MMT_SEC_ARPBIND_LEARN_MODE=pkts MMT_SEC_ARPBIND_LEARN_PKTS=60 $S/test_rule.sh …` tests the packet window.

The window, the configuration reader and the hash are the same block of C at the top of every rule's `<embedded_functions>` (rule 295 in full below).

## Bounded state

- **Fixed tables, no `malloc`.** Each rule owns one static open-addressing table of `LTD_SLOTS` (4096, a power of two) slots with linear probing. Raise the `#define` for a bigger network; memory is `LTD_SLOTS × sizeof(slot)` per rule.
- **A load cap.** Inserts stop at `LTD_MAX_KEYS` (75 % of the slots), so every probe ends on an empty slot and a lookup never scans the whole table.
- **Per-key bounds.** The binding table keeps at most `BIND_MACS` (4) MACs per IP.
- **Full-table policy.** A key that does not fit is counted in `ltd_overflow` and `on_unload()` logs the count. Binding and rate rules then have no baseline for that key and stay silent on it; the new-contact rules alert on every packet of a key they could not store (fail loud, not blind — a table filled by an attacker shows up as alerts, not as silence). Size `LTD_SLOTS` so the learning window never overflows: an overflow during learning means the baseline is incomplete.
- **Process-global, never reset.** Static state is shared by every flow and every thread of the process (the tables are not locked: run single-threaded or accept races) and lives until the process exits. `test_rule.sh` starts a fresh `mmt_sec_standalone` per pcap, so each trace learns from its own start; a long-running probe learns once.

## Pattern 1: IP–MAC binding

Learn ip → MAC (up to 4 MACs per IP) during the window; afterwards flag every packet whose binding was never learned **for an IP that was learned**. An IP first seen after the window has no baseline and never alerts; `0.0.0.0` (RFC 5227 probes) and broadcast or multicast MACs are skipped. Every packet with a forged binding alerts, so a relayed MitM stream gives one alert per relayed frame.

Rule 295 checks ARP sender fields (`arp.ar_sip`, `arp.ar_sha`; requests and replies both carry a sender binding). The whole rule:

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/295.ip_mac_binding_arp.xml -->
```xml
<beginning>
<!-- Attack: ARP cache poisoning (ettercap, arpspoof, the cyberlab arp-binding-baseline lab): the attacker sends ARP replies or requests that bind another host's IPv4 address to the attacker's MAC, so the victim sends that host's traffic to the attacker, which relays it.
     Signal: ARP, a request or reply whose sender IP was seen during the learning window with other sender MACs only. Sender IP 0.0.0.0 (RFC 5227 probes) and IPs first seen after the window are ignored. Distinctive because on a LAN an IP keeps its MAC until hardware changes, and the window holds this network's bindings.
     Sources: https://attack.mitre.org/techniques/T1557/002/ (detection: inconsistent IP-to-MAC mappings); https://www.rfc-editor.org/rfc/rfc826 (ARP sender fields); https://arxiv.org/abs/1802.09089 (Kitsune, NDSS 2018: learn the network from its first benign packets, then flag deviations)
     References: ATT&CK T1557.002; CAPEC CAPEC-94; CVE none found
     Thresholds: learning window 8 s by default (LEARN_SECS), or the first LEARN_PKTS packets with LEARN_MODE=pkts; 8 s is the benign lead-in the cyberlab baseline labs declare before their deviation. A deployment sets hours; up to 4 MACs per IP and 3072 IPs (LTD_SLOTS 4096 at 75% load). -->
<!-- Property 295: learn-then-detect IP-MAC binding from ARP sender fields; every ARP message with a never-learned binding for a known IP alerts. Evidence: lab/mmt/pcap/arp-binding-baseline.attack.pcap (cyberlab lab capture). -->
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="295" type_property="ATTACK"
    description="Learned baseline: ARP sender binds a known IP to a MAC never seen for it in the learning window (ARP poisoning)">
    <event value="COMPUTE" event_id="1"
        description="ARP request or reply"
        boolean_expression="((arp.ar_op &gt;= 1) &amp;&amp; (arp.ar_op &lt;= 2))"/>
    <event value="COMPUTE" event_id="2"
        description="sender IP-MAC binding absent from the learned baseline"
        boolean_expression="(#em_arp_binding( meta.utime, meta.packet_index, arp.ar_sip, arp.ar_sha ) == 1)"/>
</property>
<embedded_functions><![CDATA[
#include <stdint.h>
#include <sys/time.h>

/* Learning window and bounded state (skills/mmt-rule-generator/references/learn-then-detect.md). */
#define LTD_SLOTS 4096                       /* table slots, a power of two: fixed memory, no malloc */
#define LTD_MAX_KEYS ( LTD_SLOTS / 4 * 3 )   /* stop inserting at 75% load, so a probe always ends on an empty slot */
static int ltd_pkts_mode = 0;                /* MMT_SEC_ARPBIND_LEARN_MODE: secs (default) or pkts */
static double ltd_learn_secs = 8;            /* MMT_SEC_ARPBIND_LEARN_SECS */
static double ltd_learn_pkts = 10000;        /* MMT_SEC_ARPBIND_LEARN_PKTS */
static unsigned long ltd_keys = 0;           /* keys stored */
static unsigned long ltd_overflow = 0;       /* keys not stored because the table reached LTD_MAX_KEYS */

static double em_ltd_env( const char *name, double dflt ){
	const char *s = getenv( name );
	char *end;
	double v;
	if( s == NULL || *s == '\0' ) return dflt;
	v = strtod( s, &end );
	if( *end != '\0' || v < 0 ){
		mmt_warn( "Rule 295: %s=%s is not a number >= 0, keeping %g", name, s, dflt );
		return dflt;
	}
	return v;
}

/* 1 while the learning window is open: the first LEARN_SECS seconds after the first packet this rule
   evaluates, or the first LEARN_PKTS packets of the trace (meta.packet_index counts every packet). */
static inline int em_ltd_learning( const void *utime, double pkt_index ){
	static int started = 0;
	static double t0 = 0;
	const struct timeval *t = (const struct timeval *) utime;
	double now = t->tv_sec + t->tv_usec / 1e6;
	if( ltd_pkts_mode ) return pkt_index < ltd_learn_pkts;
	if( !started ){ started = 1; t0 = now; }
	return now - t0 < ltd_learn_secs;
}

/* FNV-1a over the key bytes: the first slot to probe. */
static inline uint32_t em_ltd_hash( const unsigned char *k, size_t n ){
	uint32_t h = 2166136261u;
	size_t i;
	for( i = 0; i < n; i++ ){ h ^= k[i]; h *= 16777619u; }
	return h & ( LTD_SLOTS - 1 );
}

#define BIND_MACS 4                          /* MACs learned per IP; more are counted as overflow */
struct bind_slot { unsigned char used, nmac, ip[4], mac[BIND_MACS][6]; };
static struct bind_slot bind_tab[LTD_SLOTS];

/* The slot of ip, or NULL. With insert, claims an empty slot unless the table is at LTD_MAX_KEYS. */
static inline struct bind_slot *em_bind_find( const unsigned char *ip, int insert ){
	uint32_t i = em_ltd_hash( ip, 4 );
	for( ;; i = ( i + 1 ) & ( LTD_SLOTS - 1 ) ){
		struct bind_slot *s = &bind_tab[ i ];
		if( s->used && memcmp( s->ip, ip, 4 ) == 0 ) return s;
		if( s->used ) continue;
		if( !insert || ltd_keys >= LTD_MAX_KEYS ) return NULL;
		s->used = 1; memcpy( s->ip, ip, 4 ); ltd_keys++;
		return s;
	}
}

/* Learning: remember ip -> mac. After the window: 1 when ip was learned and mac was never learned for it.
   An IP first seen after the window has no baseline and never alerts. */
static inline int em_bind_check( int learning, const void *ip_v, const void *mac_v ){
	const unsigned char *ip = (const unsigned char *) ip_v, *mac = (const unsigned char *) mac_v;
	struct bind_slot *s;
	int i;
	if( ip == NULL || mac == NULL || ( ip[0] | ip[1] | ip[2] | ip[3] ) == 0 ) return 0;
	if( mac[0] & 1 ) return 0;               /* broadcast or multicast MAC: no host binding */
	s = em_bind_find( ip, learning );
	if( s == NULL ){
		if( learning ) ltd_overflow++;
		return 0;
	}
	for( i = 0; i < s->nmac; i++ )
		if( memcmp( s->mac[ i ], mac, 6 ) == 0 ) return 0;
	if( !learning ) return 1;
	if( s->nmac < BIND_MACS ) memcpy( s->mac[ s->nmac++ ], mac, 6 );
	else ltd_overflow++;
	return 0;
}

static inline int em_arp_binding( const void *utime, double pkt_index, const void *sip, const void *sha ){
	return em_bind_check( em_ltd_learning( utime, pkt_index ), sip, sha );
}

void on_load(){
	const char *mode = getenv( "MMT_SEC_ARPBIND_LEARN_MODE" );
	ltd_pkts_mode = ( mode != NULL && strcmp( mode, "pkts" ) == 0 );
	if( mode != NULL && !ltd_pkts_mode && strcmp( mode, "secs" ) != 0 )
		mmt_warn( "Rule 295: MMT_SEC_ARPBIND_LEARN_MODE=%s is neither secs nor pkts, using secs", mode );
	ltd_learn_secs = em_ltd_env( "MMT_SEC_ARPBIND_LEARN_SECS", ltd_learn_secs );
	ltd_learn_pkts = em_ltd_env( "MMT_SEC_ARPBIND_LEARN_PKTS", ltd_learn_pkts );
	mmt_info( "Rule 295: learning window %g %s, %d IPs x %d MACs",
		ltd_pkts_mode ? ltd_learn_pkts : ltd_learn_secs, ltd_pkts_mode ? "packets" : "seconds", LTD_MAX_KEYS, BIND_MACS );
}

void on_unload(){
	if( ltd_overflow > 0 )
		mmt_warn( "Rule 295: table full, %lu binding(s) not stored (raise LTD_SLOTS)", ltd_overflow );
}
]]></embedded_functions>
</beginning>
```

Rule 296 checks IPv4 frames on both sides, `(ip.src, ethernet.src)` and `(ip.dst, ethernet.dst)`, which catches the relay even when the forged ARP is not captured. Same tables; only the events and the entry function change:

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/296.ip_mac_binding_frame.xml -->
```xml
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="296" type_property="ATTACK"
    description="Learned baseline: IPv4 frame binds a known IP to a MAC never seen for it in the learning window (ARP MitM relay)">
    <event value="COMPUTE" event_id="1"
        description="IPv4 frame between two addresses"
        boolean_expression="(ip.src != ip.dst)"/>
    <event value="COMPUTE" event_id="2"
        description="source or destination IP-MAC binding absent from the learned baseline"
        boolean_expression="(#em_frame_binding( meta.utime, meta.packet_index, ip.src, ethernet.src, ip.dst, ethernet.dst ) == 1)"/>
</property>
```

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/296.ip_mac_binding_frame.xml -->
```c
static inline int em_frame_binding( const void *utime, double pkt_index, const void *src, const void *esrc,
		const void *dst, const void *edst ){
	int learning = em_ltd_learning( utime, pkt_index );
	int src_dev = em_bind_check( learning, src, esrc );
	int dst_dev = em_bind_check( learning, dst, edst );
	return src_dev || dst_dev;
}
```

Look-alikes: a replaced NIC, a VM moved to another host, a router failover (one IP behind a new gateway MAC). Off-subnet IPs all sit behind the gateway's MAC and learn as such.

## Pattern 2: new peer and new port

Learn a set of keys from **client SYNs** (`(tcp.flags == 2)`) during the window; afterwards the first SYN of a key never learned alerts once and the key is stored. The SYN context matters: keyed on every TCP segment, each server reply's ephemeral destination port would look new and the benign twin would alert (measured: 37 false alerts on `new-port-benign.pcap` with the context dropped).

Rule 297 keys on `(ip.src, ip.dst)`:

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/297.new_peer.xml -->
```xml
    <event value="COMPUTE" event_id="1"
        description="TCP SYN (connection attempt)"
        boolean_expression="(tcp.flags == 2)"/>
    <event value="COMPUTE" event_id="2"
        description="source-destination pair absent from the learned baseline"
        boolean_expression="(#em_new_peer( meta.utime, meta.packet_index, ip.src, ip.dst ) == 1)"/>
```

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/297.new_peer.xml -->
```c
#define KEY_LEN 8                            /* ip.src then ip.dst */
struct key_slot { unsigned char used, key[KEY_LEN]; };
static struct key_slot key_tab[LTD_SLOTS];

/* 1 when key is stored. Otherwise stores it and returns 0, or returns -1 when the table is at LTD_MAX_KEYS. */
static inline int em_key_seen_or_add( const unsigned char *key ){
	uint32_t i = em_ltd_hash( key, KEY_LEN );
	for( ;; i = ( i + 1 ) & ( LTD_SLOTS - 1 ) ){
		struct key_slot *s = &key_tab[ i ];
		if( s->used && memcmp( s->key, key, KEY_LEN ) == 0 ) return 1;
		if( s->used ) continue;
		if( ltd_keys >= LTD_MAX_KEYS ){ ltd_overflow++; return -1; }
		s->used = 1; memcpy( s->key, key, KEY_LEN ); ltd_keys++;
		return 0;
	}
}

/* Learning: store the key. After the window: 1 for the first packet of a key never stored (a first contact),
   which is then stored so it alerts once. With the table full every unstored key alerts: fail loud, not blind. */
static inline int em_first_contact( int learning, const unsigned char *key ){
	int seen = em_key_seen_or_add( key );
	return !learning && seen != 1;
}

static inline int em_new_peer( const void *utime, double pkt_index, const void *src, const void *dst ){
	unsigned char key[ KEY_LEN ];
	int learning = em_ltd_learning( utime, pkt_index );
	if( src == NULL || dst == NULL ) return 0;
	memcpy( key, src, 4 ); memcpy( key + 4, dst, 4 );
	return em_first_contact( learning, key );
}
```

Rule 298 keys on `(ip.dst, tcp.dest_port)`, a service on a host nobody used during learning; the table code is the same with `KEY_LEN 6`:

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/298.new_port.xml -->
```xml
        boolean_expression="(#em_new_port( meta.utime, meta.packet_index, ip.dst, tcp.dest_port ) == 1)"/>
```

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/298.new_port.xml -->
```c
static inline int em_new_port( const void *utime, double pkt_index, const void *dst, double port ){
	unsigned char key[ KEY_LEN ];
	unsigned int p = (unsigned int) port;
	int learning = em_ltd_learning( utime, pkt_index );
	if( dst == NULL ) return 0;
	memcpy( key, dst, 4 ); key[ 4 ] = (unsigned char)( p >> 8 ); key[ 5 ] = (unsigned char)( p & 0xff );
	return em_first_contact( learning, key );
}
```

Look-alikes: a new legitimate client, a software update reaching a new server, a scheduled job that did not run during the window. The rule cannot tell them apart; a longer window makes them rarer.

## Pattern 3: per-host rate baseline

Count SYNs per source in fixed buckets (1 s). During the window keep each host's **busiest** bucket (not the mean: the mean makes every burst look anomalous). Afterwards a host alerts once per bucket when its count passes `max(K × busiest, MIN)`; hosts first seen after the window are skipped. `MIN` keeps a host that learned one connection per bucket from alerting on three.

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/299.host_rate_baseline.xml -->
```c
static double rate_k = 2;                  /* MMT_SEC_HOSTRATE_K */
static double rate_min = 4;                /* MMT_SEC_HOSTRATE_MIN: the limit never drops below this count */
static double rate_bucket_secs = 1;        /* MMT_SEC_HOSTRATE_BUCKET_SECS */

struct rate_slot { unsigned char used, ip[4]; unsigned long learned_max, count; long bucket; };
static struct rate_slot rate_tab[LTD_SLOTS];

/* The slot of ip, or NULL. With insert, claims an empty slot unless the table is at LTD_MAX_KEYS. */
static inline struct rate_slot *em_rate_find( const unsigned char *ip, int insert ){
	uint32_t i = em_ltd_hash( ip, 4 );
	for( ;; i = ( i + 1 ) & ( LTD_SLOTS - 1 ) ){
		struct rate_slot *s = &rate_tab[ i ];
		if( s->used && memcmp( s->ip, ip, 4 ) == 0 ) return s;
		if( s->used ) continue;
		if( !insert || ltd_keys >= LTD_MAX_KEYS ) return NULL;
		s->used = 1; memcpy( s->ip, ip, 4 ); s->bucket = -1; ltd_keys++;
		return s;
	}
}

/* Learning: track each source's busiest bucket. After the window: 1 for the packet that takes a learned
   source past max(K x busiest, MIN) in the current bucket, so a spike alerts once per bucket. */
static inline int em_host_rate( const void *utime, double pkt_index, const void *src ){
	const struct timeval *t = (const struct timeval *) utime;
	int learning = em_ltd_learning( utime, pkt_index );
	long bucket = (long)( ( t->tv_sec + t->tv_usec / 1e6 ) / rate_bucket_secs );
	struct rate_slot *s;
	double limit;
	if( src == NULL ) return 0;
	s = em_rate_find( (const unsigned char *) src, learning );
	if( s == NULL ){
		if( learning ) ltd_overflow++;
		return 0;
	}
	if( s->bucket != bucket ){ s->bucket = bucket; s->count = 0; }
	s->count++;
	if( learning ){
		if( s->count > s->learned_max ) s->learned_max = s->count;
		return 0;
	}
	limit = rate_k * s->learned_max;
	if( limit < rate_min ) limit = rate_min;
	return s->count == (unsigned long) limit + 1;
}
```

`on_load()` adds the three rate settings to the window variables:

<!-- snippet: examples/2026-12-04-learn-then-detect/mmt-rules/299.host_rate_baseline.xml -->
```c
	rate_k = em_ltd_env( "MMT_SEC_HOSTRATE_K", rate_k );
	rate_min = em_ltd_env( "MMT_SEC_HOSTRATE_MIN", rate_min );
	rate_bucket_secs = em_ltd_env( "MMT_SEC_HOSTRATE_BUCKET_SECS", rate_bucket_secs );
	if( rate_bucket_secs <= 0 ){
		mmt_warn( "Rule 299: MMT_SEC_HOSTRATE_BUCKET_SECS must be > 0, using 1" );
		rate_bucket_secs = 1;
	}
```

On the multi-client-baseline lab the generator learns 2 SYNs per second and spikes to 6–7: limit `max(2 × 2, 4) = 4`, one alert in each of the 8 spike seconds; the benign twin never exceeds 2.

## Testing

- **Lab capture with a benign lead-in.** The trace must start with benign traffic at least as long as the window, then deviate. cyberlab's `arp-binding-baseline` (ARP poisoning plus relay after 8 s) and `multi-client-baseline` (`new-port`, `rate-spike` and their benign twins) are built for this; the bundle adds a `new-peer` copy of the latter whose client-b first connects after the window. A crafted pcap proves only the fields: the window is UNTESTED (`references/lab-traffic.md`).
- **Default benign set.** Attach the scenarios as for any rule, but read the result with the trace length: most `benign-noise` scenario traces last under 8 s, so a rule with the default window never leaves learning on them and its 0 alerts proves nothing. Report that, and add an informational run that learns on the first half of each scenario's packets (`LEARN_MODE=pkts`, `LEARN_PKTS` = half the frames) and detects on the second half. New-contact rules can alert there on contacts that first appear in the second half; that is their signal, not a defect, and it belongs in the report.
- **Sensitivity.** A mutation of the learning hunk must fail the test: skipping the learning insert drops the binding rules to 0 alerts on the attack trace, removing the window gate from rule 297 makes the benign twin alert, `MMT_SEC_HOSTRATE_K=0.5 MMT_SEC_HOSTRATE_MIN=0` makes rule 299 alert on its benign twin.
- **`--valgrind`** on the final run (`test_rule.sh` fails the runtime check on any memory error).

## Limits and scaling

- IPv4 only (`ip.src`, `arp.ar_sip` are 4 bytes); an IPv6 variant needs 16-byte keys (`ipv6.src`).
- Exact tables cost memory per key. For a large network replace them with fixed-size sketches: a Bloom filter for the seen-key sets (no false alerts from the filter, but a false "seen" hides a new peer) and a count-min sketch for rates (overestimates, so more false alerts). Keep the exact table for templates and labs: it is easy to explain and to test.
- The baseline never adapts: anything that changes after the window alerts until the process restarts. A deployment that needs adaptation must age keys out (an LRU or a second, rolling window), which none of these rules does.
