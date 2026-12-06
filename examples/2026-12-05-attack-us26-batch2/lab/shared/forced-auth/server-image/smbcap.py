#!/usr/bin/env python3
# A minimal SMB NTLM capture server (Responder/impacket smbserver style). Sends an NTLMSSP CHALLENGE
# with either the fixed challenge 1122334455667788 (the impacket/Responder default marker) or a
# random per-start challenge. Captures any NTLM authentication; runs no payload.
import sys, os, argparse
from impacket import smbserver
ap = argparse.ArgumentParser()
ap.add_argument("--challenge", default="fixed")
ap.add_argument("--smb2", default="on")
a = ap.parse_args()
srv = smbserver.SimpleSMBServer(listenAddress="0.0.0.0", listenPort=445)
srv.addShare("PUBLIC", "/srv/public", "lab public share")
srv.setSMB2Support(a.smb2 != "off")
if a.challenge == "fixed":
    srv.setSMBChallenge("1122334455667788")
    print("[smbcap] fixed NTLM server challenge 1122334455667788, smb2=%s" % a.smb2)
else:
    srv.setSMBChallenge(os.urandom(8).hex())
    print("[smbcap] random NTLM server challenge, smb2=%s" % a.smb2)
srv.setLogFile("")
srv.start()