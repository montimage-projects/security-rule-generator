# Step 3 — Attack Explanation and Rule Design

## Attack Explanation (3-5 sentences)

CVE-2023-44487 is an HTTP/2 protocol-level denial-of-service attack. An attacker opens many HTTP/2 streams by sending HEADERS frames, then immediately cancels each stream with a RST_STREAM frame carrying error code NO_ERROR. This rapid create-and-destroy cycle exhausts server-side stream resources (memory, state tables) faster than the server can clean them up, causing resource exhaustion and service degradation. The attack was exploited in the wild in August–October 2023, achieving peak rates of 398 million requests per second against Google Cloud.

## Design Table

| Event | Packet | Condition | Back-references | Window |
|-------|--------|-----------|-----------------|--------|
| event_1: Stream creation | HTTP/2 HEADERS frame | h2.frame_type == 0x01 (HEADERS) | — | — |
| event_2: Stream cancellation | HTTP/2 RST_STREAM frame | h2.frame_type == 0x03 (RST_STREAM) AND h2.error_code == 0x0 (NO_ERROR) | Same stream ID range, same connection | Within 10 seconds of event_1 |
| event_3: Rate threshold | Count of event_1 + event_2 pairs | h2_stream_count >= 5 | Same source IP | 10-second sliding window |

## Rule Type: ATTACK

## False-Positive Risks

| Risk | Mitigation |
|------|-----------|
| Normal rapid retries (e.g., CDN edge retries) | Threshold of ≥5 resets in 10s window filters low-volume |
| HTTP/2 server push cancellation | Server-initiated, not client; distinguish by direction |
| HTTP/2 stream priority changes | Uses PRIORITY frame, not RST_STREAM |
| Connection-level GOAWAY | Different frame type (0x07), not RST_STREAM |

## MMT-DPI Attributes Needed

Based on the HTTP/2 protocol, we need:
- `h2.frame_type` — HTTP/2 frame type (HEADERS=0x01, RST_STREAM=0x03)
- `h2.error_code` — RST_STREAM error code (NO_ERROR=0x0)
- `h2.stream_id` — Stream identifier
- `h2.flags` — HTTP/2 frame flags
- `http2` protocol classification

## Assumptions (unattended)
- If `h2.frame_type` is not directly available in MMT-DPI, we'll use `tcp.p_payload` scanning for HTTP/2 frame headers
- Threshold: ≥5 RST_STREAM events from same source within 10 seconds
