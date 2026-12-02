#!/usr/bin/env python3
"""Fetch selected members of a CSE-CIC-IDS2018 day pcap.zip from the public
S3 bucket by HTTP range requests (no full-archive download).

usage: zipget.py <Day-DD-MM-YYYY> <outdir> <member-regex>
       zipget.py --list <Day-DD-MM-YYYY>

Each member is fetched with one ranged GET of exactly its compressed bytes,
inflated on the fly, checked against the central-directory CRC32 and size,
and written as <outdir>/<member>.pcap. SHA256SUMS is written at the end.
Re-running skips members already verified (<file>.ok).
"""
import hashlib, io, os, re, struct, sys, urllib.parse, urllib.request, zipfile, zlib
from concurrent.futures import ThreadPoolExecutor

BASE = 'https://cse-cic-ids2018.s3.amazonaws.com/'


class HttpRangeFile(io.RawIOBase):
    """Seekable read-only file over HTTP range requests (enough for zipfile
    to parse the central directory)."""
    def __init__(self, url):
        self.url, self.pos = url, 0
        r = urllib.request.urlopen(urllib.request.Request(url, method='HEAD'))
        self.size = int(r.headers['Content-Length'])
    def seekable(self): return True
    def readable(self): return True
    def tell(self): return self.pos
    def seek(self, o, w=0):
        self.pos = o if w == 0 else (self.pos + o if w == 1 else self.size + o)
        return self.pos
    def read(self, n=-1):
        if n < 0: n = self.size - self.pos
        if n == 0 or self.pos >= self.size: return b''
        end = min(self.pos + n, self.size) - 1
        d = urllib.request.urlopen(urllib.request.Request(
            self.url, headers={'Range': 'bytes=%d-%d' % (self.pos, end)})).read()
        self.pos += len(d)
        return d
    def readinto(self, b):
        d = self.read(len(b)); b[:len(d)] = d; return len(d)


def day_url(day):
    return BASE + urllib.parse.quote('Original Network Traffic and Log data/%s/pcap.zip' % day)


def fetch(url, info, outdir):
    name = os.path.basename(info.filename) + '.pcap'
    dst = os.path.join(outdir, name)
    if os.path.exists(dst + '.ok'):
        return open(dst + '.ok').read().strip()
    h = urllib.request.urlopen(urllib.request.Request(url, headers={
        'Range': 'bytes=%d-%d' % (info.header_offset, info.header_offset + 29)})).read()
    nlen, xlen = struct.unpack('<HH', h[26:30])
    start = info.header_offset + 30 + nlen + xlen
    r = urllib.request.urlopen(urllib.request.Request(url, headers={
        'Range': 'bytes=%d-%d' % (start, start + info.compress_size - 1)}), timeout=120)
    inflater = zlib.decompressobj(-15) if info.compress_type == zipfile.ZIP_DEFLATED else None
    crc, sha, size = 0, hashlib.sha256(), 0
    with open(dst + '.part', 'wb') as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                chunk = inflater.flush() if inflater else b''
                if not chunk: break
                inflater = None
            elif inflater:
                chunk = inflater.decompress(chunk)
            crc = zlib.crc32(chunk, crc); sha.update(chunk); size += len(chunk); f.write(chunk)
    if crc != info.CRC or size != info.file_size:
        raise RuntimeError('CRC/size mismatch: ' + name)
    os.rename(dst + '.part', dst)
    line = '%s  %s' % (sha.hexdigest(), name)
    open(dst + '.ok', 'w').write(line + '\n')
    return line


def main():
    if sys.argv[1] == '--list':
        z = zipfile.ZipFile(HttpRangeFile(day_url(sys.argv[2])))
        for i in z.infolist():
            print(i.filename, i.compress_size, i.file_size, i.CRC, sep='\t')
        return
    day, outdir, regex = sys.argv[1:4]
    url = day_url(day)
    z = zipfile.ZipFile(HttpRangeFile(url))
    sel = [i for i in z.infolist() if i.file_size > 0 and re.search(regex, i.filename)]
    os.makedirs(outdir, exist_ok=True)
    with ThreadPoolExecutor(int(os.environ.get('J', '8'))) as ex:
        res = list(ex.map(lambda i: fetch(url, i, outdir), sel))
    with open(os.path.join(outdir, 'SHA256SUMS'), 'w') as f:
        f.write('\n'.join(sorted(res, key=lambda l: l.split()[1])) + '\n')
    print('members', len(sel), 'bytes', sum(i.file_size for i in sel))


if __name__ == '__main__':
    main()
