// Which rules were written for which pilot pcap of the ATT&CK US26 run (examples/2026-12-02-attack-us26/
// report.md section 3). Shared by the case-study page and the landing card so their own-rule counts agree.
export type Engine = "snort" | "suricata" | "mmt";
export const OWN_RULES: Record<string, Record<Engine, string[]>> = {
  "T1046-Network_Service_Discovery1": { mmt: ["265", "266", "267", "268"], snort: ["1091001", "1091002", "1091003"], suricata: ["1092001", "1092002"] },
  "T1190-Exploit_Public-Facing_Application-HTTP1": { mmt: ["269"], snort: ["1091010", "1091011", "1091012", "1091013"], suricata: ["1092010", "1092011"] },
  "T1203-Exploitation_for_Client_Execution": { mmt: ["270", "271"], snort: ["1091030", "1091031", "1091032", "1091033"], suricata: ["1092020", "1092021"] },
  "T1210-Exploitation_of_Remote_Services-HTTP": { mmt: ["272", "273", "274", "275"], snort: ["1091020", "1091021", "1091022", "1091023", "1091024"], suricata: ["1092030", "1092031", "1092032", "1092033", "1092034"] },
  "T1498.001-Network_Denial_of_Service-HTTP": { mmt: ["276"], snort: ["1091050", "1091051"], suricata: ["1092040"] },
  "T1498.001-Network_Denial_of_Service-TCP": { mmt: ["277", "278"], snort: ["1091052", "1091053"], suricata: ["1092041", "1092042"] },
};
type Fired = Record<string, Record<string, { id: string; n: number }[]>>;
/** True when a rule written for this pcap fired on it (runs/<engine>/<pcap>/counts.tsv). */
export function ownHit(fired: unknown, engine: Engine, capture: string): boolean {
  const own = OWN_RULES[capture]?.[engine] ?? [];
  return ((fired as Fired)[engine]?.[capture] ?? []).some((x) => own.includes(x.id));
}
