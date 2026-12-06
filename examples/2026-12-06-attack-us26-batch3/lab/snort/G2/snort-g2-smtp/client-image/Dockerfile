# SMTP client generator for the attack-us26-b3-g2 lab: swaks (real open-source SMTP transaction tool,
# the dataset's T1667 tool) plus python3 (recipient-enumeration reimplementation), digest-pinned base.
# invoice-884213.docm is an INERT stand-in: only the MIME filename/type is the marker, no macro/payload.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends swaks perl ca-certificates python3 netcat-openbsd \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /lab \
 && printf 'PK\003\004 INERT LAB DOCUMENT -- not a real macro-enabled document, no VBA, no payload.\n' > /lab/invoice-884213.docm \
 && printf 'PK\003\004 INERT benign docx stand-in\n' > /lab/q3-report.docx \
 && printf '%%PDF-1.4 INERT benign pdf stand-in\n%%%%EOF\n' > /lab/minutes.pdf
COPY run.sh /lab/run.sh
COPY smtp_enum.py /lab/smtp_enum.py
RUN chmod 0755 /lab/run.sh
LABEL org.opencontainers.image.title="attack-us26-b3-g2 smtp client (swaks + python)" \
      org.opencontainers.image.source="https://github.com/jetmore/swaks"
ENTRYPOINT ["/bin/bash","/lab/run.sh"]
