"""DVWA session helper: create the database, log in as the default admin, set security=low."""
import re, time, requests
BASE = "http://victim"
def token(html):
    m = re.search(r"name='user_token' value='([0-9a-f]+)'", html)
    return m.group(1) if m else ""
def session(ua="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"):
    s = requests.Session()
    s.headers.update({"User-Agent": ua, "Accept-Language": "en-US,en;q=0.5"})
    for i in range(90):
        try:
            if s.get(BASE + "/login.php", timeout=3).status_code == 200: break
        except Exception: pass
        time.sleep(1)
    r = s.get(BASE + "/setup.php")
    s.post(BASE + "/setup.php", data={"create_db": "Create / Reset Database", "user_token": token(r.text)})
    time.sleep(2)
    r = s.get(BASE + "/login.php")
    s.post(BASE + "/login.php", data={"username": "admin", "password": "password", "Login": "Login", "user_token": token(r.text)})
    s.cookies.set("security", "low", domain="victim")
    s.cookies.set("security", "low")
    return s
