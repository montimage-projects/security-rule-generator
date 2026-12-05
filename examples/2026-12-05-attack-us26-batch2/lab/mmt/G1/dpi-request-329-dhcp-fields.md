# DPI request (note only; no issue opened — unattended read-only run)

MMT-DPI 1.10.3 (6a0afb46) dhcp dissector exposes no protocol fields (dpi-lookup proto dhcp lists only
generic p_hdr/p_data/p_payload/packet_count/...). Rule 329 (DHCP starvation, T1499.002) must hand-parse
udp.p_payload (magic-cookie-anchored BOOTP chaddr read) as a WORKAROUND, capping it at PARTIAL.

Requested dissected attributes: dhcp.msg_type (option 53), dhcp.chaddr, dhcp.xid, dhcp.requested_addr,
dhcp.option.param_req_list — so DHCP starvation / rogue-server rules need no payload byte-parsing.
