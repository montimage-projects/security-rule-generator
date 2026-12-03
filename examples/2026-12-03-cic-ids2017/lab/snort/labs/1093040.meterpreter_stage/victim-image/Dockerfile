# Metasploit Framework 6.5.13 (image built 2026-11-26) plus a benign Windows PE (pip's distlib launcher) for the benign service
FROM metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9
COPY --from=python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b /usr/local/lib/python3.12/site-packages/pip/_vendor/distlib/t32.exe /srv/benign/t32.exe
COPY --from=python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b /usr/local/lib/python3.12/site-packages/pip/_vendor/distlib/w32.exe /srv/benign/w32.exe
