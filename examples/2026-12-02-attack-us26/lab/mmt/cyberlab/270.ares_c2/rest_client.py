"""Benign python-requests client of a REST API on the same port: device status reports, item listing, a file upload
and near-miss paths (/api/<name>/report with a short or no number). Usage: rest_client.py <server>
"""
import sys, time, requests
S = sys.argv[1]
for i in range(6):
    requests.post(S + "/api/v1/devices/42/status", json={"temp": 21.5 + i, "ok": True})
    requests.get(S + "/api/v1/items", params={"page": i})
    time.sleep(1)
requests.post(S + "/api/team_42/report", data={"output": "weekly report"})
requests.post(S + "/api/alice_smith/hello", json={"msg": "hi"})
requests.post(S + "/api/v1/files/upload", files={"uploaded": ("chart.png", b"\x89PNG\r\n\x1a\nnotreallyapng")})
print("rest client done")
