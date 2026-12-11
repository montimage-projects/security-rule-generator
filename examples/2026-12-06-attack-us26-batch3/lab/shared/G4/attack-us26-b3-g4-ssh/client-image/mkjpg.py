#!/usr/bin/env python3
"""Write a deterministic 640x480 JPEG 'photo' (gradient + seeded noise) for the scp modes;
large enough for steghide to embed a short text."""
import random, sys
from PIL import Image
w, h = 640, 480
r = random.Random(2041)
im = Image.new("RGB", (w, h))
im.putdata([(((x * 255) // w + r.randrange(40)) % 256, ((y * 255) // h + r.randrange(40)) % 256, r.randrange(256)) for y in range(h) for x in range(w)])
im.save(sys.argv[1], "JPEG", quality=85)
