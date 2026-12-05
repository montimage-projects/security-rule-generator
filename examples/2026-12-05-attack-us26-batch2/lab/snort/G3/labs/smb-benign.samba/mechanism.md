# Mechanism: Ordinary SMB file and RPC use against a Samba server (benign for every SMB rule of G3)

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real smbclient, rpcclient and net rpc against Samba: share listing, file get/put, srvsvc/lsarpc/samr queries, svcctl service listing.
