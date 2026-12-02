#!/usr/bin/env python2
"""Run the unmodified Ares 2016 agent against the lab C2 (settings overridden, screen grab stubbed)."""
import os, sys, types, runpy
os.environ.setdefault("temp", "/tmp")
sys.path.insert(0, "/ares/agent/python")
os.chdir("/ares/agent/python")
import settings
settings.SERVER_URL = "http://victim:8080"
settings.REQUEST_INTERVAL = 1
settings.PAUSE_AT_START = 1
settings.DEBUG = True
from PIL import Image
stub = types.ModuleType("PIL.ImageGrab")
stub.grab = lambda *a, **k: Image.new("RGB", (320, 200), (40, 90, 160))
sys.modules["PIL.ImageGrab"] = stub
import PIL
PIL.ImageGrab = stub
runpy.run_path("/ares/agent/python/agent.py", run_name="__main__")
