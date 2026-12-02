# Benign look-alike client: python-requests (same library and version as the Ares agent) talking to a REST API:
# JSON heartbeats every 2 s, a form report, a file upload and a GET.
import time
import requests
B = "http://victim:8080"
time.sleep(4)
for i in range(12):
    requests.post(B + "/api/v1/devices/sensor-42/heartbeat", json={"platform": "Linux 5.15", "hostname": "sensor-42", "username": "svc"})
    time.sleep(2)
requests.post(B + "/api/v1/report", data={"output": "disk ok\n"})
requests.post(B + "/api/v1/upload", files={"uploaded": open("/etc/hostname", "rb")})
print(requests.get(B + "/api/v1/items").text)
