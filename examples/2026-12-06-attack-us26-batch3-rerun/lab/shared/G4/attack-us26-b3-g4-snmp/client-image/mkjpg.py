#!/usr/bin/env python3
"""Write a small deterministic JPEG (a gradient 'photo') for the scp modes."""
import sys
from PIL import Image
w, h = 160, 120
im = Image.new("RGB", (w, h))
im.putdata([((x * 255) // w, (y * 255) // h, 128) for y in range(h) for x in range(w)])
im.save(sys.argv[1], "JPEG", quality=90)
