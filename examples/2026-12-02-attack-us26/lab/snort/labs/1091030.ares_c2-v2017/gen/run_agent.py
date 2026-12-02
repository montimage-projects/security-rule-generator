#!/usr/bin/env python2
"""Run the unmodified Ares 2017 agent against the lab C2 (screen grab stubbed: no display in the container)."""
import os, sys, types, runpy
sys.path.insert(0, "/ares/agent")
os.chdir("/ares/agent")
from PIL import Image
stub = types.ModuleType("pyscreenshot")
stub.grab = lambda *a, **k: Image.new("RGB", (320, 200), (40, 90, 160))
sys.modules["pyscreenshot"] = stub
runpy.run_path("/ares/agent/agent.py", run_name="__main__")
