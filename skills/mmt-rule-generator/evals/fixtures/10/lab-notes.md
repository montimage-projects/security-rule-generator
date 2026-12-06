# Lab notes (eval fixture)

Mission `faketls`, built by a colleague from memory of the tool, not from its source.

- `out/attack.pcap`: client and server handshake, then fixed-length records.
- In every session of the trace the ServerHello random, the session id and the key_share are 32 zero bytes.
  The colleague's note says: "the server leaves these empty, so 32 zero bytes are a perfect signature".
- The fake certificate record is 835 bytes long (record header `17 03 03 03 43`).
