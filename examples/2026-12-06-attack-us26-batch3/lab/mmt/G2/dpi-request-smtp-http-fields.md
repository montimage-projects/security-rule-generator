# DPI request (note only, not filed): SMTP and HTTP body fields in MMT-DPI 1.10.3

Batch 3 G2 rules 395, 396, 398, 399 (SMTP) and 400, 401, 402 (HTTP bodies) parse `tcp.p_payload` because MMT-DPI 1.10.3 (6a0afb46) exposes:

- **smtp**: only generic attributes (`smtp.p_hdr`, `p_data`, `p_payload`, `packet_count`, `data_count`, `payload_count`, `first_packet_time`, `last_packet_time`, `p_data_len`, `stats`). Requested: `smtp.command`, `smtp.command_arg` (MAIL FROM / RCPT TO address), `smtp.reply_code`, `smtp.reply_enhanced_code`, `smtp.mail_from`, `smtp.rcpt_to`, and MIME part `content_type` / `filename` per attachment. Classification also starts only after the banner and EHLO.
- **http**: `http.data` was never extracted on the G2 traces (probe_attrs count 0), and there is no numeric status-code attribute (`http.response` gives "200 OK"). Requested: a reliable `http.data` (body bytes per message) and `http.status_code`.

Evidence: `probe_attrs.sh` outputs in rulegen/mmt-G2.md (DPI gap section); `dpi-lookup proto smtp` / `proto http`.
