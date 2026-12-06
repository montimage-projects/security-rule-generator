import re,sys,struct
pat=re.compile(rb'NTLMSSP\x00\x02\x00\x00\x00[\s\S]{12}([\s\S]{8})')
fixed={bytes.fromhex('1122334455667788'),b'\xaa'*8,b'A'*8}
for f in sys.argv[1:]:
    try: d=open(f,'rb').read()
    except Exception as e: print('ERR',f,e); continue
    ch=[m.group(1) for m in pat.finditer(d)]
    if not ch: continue
    fx=[c.hex() for c in ch if c in fixed]
    print(('FIXED' if fx else 'rand '), len(ch), sorted(set(c.hex() for c in ch))[:4], f)
