# Mechanism: T1204.001 malicious link fetched with GNU wget (Windows PE and ELF placeholders) and benign downloads

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real GNU wget (alpine package) follows links to an inert 512-byte "MZ" placeholder named like an invoice and an inert ELF placeholder; benign: wget fetching html/tar.gz/pdf, curl and a browser User-Agent fetching the same .exe.
