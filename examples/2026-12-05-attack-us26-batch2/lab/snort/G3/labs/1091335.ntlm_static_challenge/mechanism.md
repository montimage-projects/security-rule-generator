# Mechanism: Forced SMB authentication to an impacket smbserver.py capture server (fixed NTLM challenge)

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

the victim side is a real Samba smbclient authenticating (lab placeholder credentials) to a real impacket smbserver.py, the server attackers run to capture NTLMSSP exchanges.
