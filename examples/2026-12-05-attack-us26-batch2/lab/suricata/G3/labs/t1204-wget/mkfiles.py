"""Write the lab's inert download files into www/ (run once on the host before cyberlab run).
invoice-2026-12.exe: 'MZ' DOS header with e_lfanew 0x40 and a 'PE\\0\\0' signature, then zeros: the magic bytes of a
Windows executable but no code (not a program). dl/update: an ELF identification header then zeros (no code).
"""
from pathlib import Path
w = Path(__file__).resolve().parent / "www"
(w / "dl").mkdir(parents=True, exist_ok=True)
pe = bytearray(512); pe[0:2] = b"MZ"; pe[0x3c:0x40] = (0x40).to_bytes(4, "little"); pe[0x40:0x44] = b"PE\0\0"
pe[0x100:0x130] = b"inert lab sample - not a program".ljust(48, b"\0")
(w / "invoice-2026-12.exe").write_bytes(bytes(pe))
elf = bytearray(256); elf[0:7] = b"\x7fELF\x02\x01\x01"
(w / "dl" / "update").write_bytes(bytes(elf))
(w / "readme.txt").write_text("Lab readme: nothing to see here.\n")
(w / "index.html").write_text("<!doctype html><title>lab</title><p>downloads: <a href=readme.txt>readme</a>\n")
(w / "report.pdf").write_bytes(b"%PDF-1.4\n% inert lab stub\n%%EOF\n")
print("written", sorted(str(p.relative_to(w)) for p in w.rglob("*") if p.is_file()))
