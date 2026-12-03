"""Selenium 4 + headless Chromium helper for DVWA labs (lab host 'victim' only)."""
import time
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select
from selenium.common.exceptions import NoAlertPresentException, UnexpectedAlertPresentException

B = "http://victim"

def browser():
    o = webdriver.ChromeOptions()
    o.binary_location = "/usr/bin/chromium"
    for a in ["--headless=new", "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--no-first-run",
              "--disable-background-networking", "--disable-component-update", "--disable-sync",
              "--disable-features=Translate,OptimizationHints,MediaRouter"]:
        o.add_argument(a)
    o.set_capability("unhandledPromptBehavior", "accept")
    d = webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=o)
    d.set_page_load_timeout(60)
    return d

class Dvwa:
    def __init__(self):
        self.d = browser()
    def dismiss(self):
        # stored XSS pops one alert per stored entry on every page load: accept them all
        for i in range(20):
            try:
                self.d.switch_to.alert.accept(); time.sleep(0.2)
            except NoAlertPresentException:
                return
    def go(self, url):
        try:
            self.d.get(url if url.startswith("http") else B + url)
        except UnexpectedAlertPresentException:
            pass
        self.dismiss()
    def click(self, name):
        try:
            self.d.find_element(By.NAME, name).click()
        except UnexpectedAlertPresentException:
            pass
        time.sleep(0.5); self.dismiss()
    def fill(self, name, text):
        try:
            e = self.d.find_element(By.NAME, name)
        except UnexpectedAlertPresentException:
            self.dismiss(); e = self.d.find_element(By.NAME, name)
        e.clear(); e.send_keys(text)
    def submit(self, name):
        try:
            self.d.find_element(By.NAME, name).submit()
        except UnexpectedAlertPresentException:
            pass
        time.sleep(0.5); self.dismiss()
    def wait_up(self):
        for i in range(90):
            try:
                self.d.get(B + "/login.php")
                if "Login" in self.d.page_source:
                    return
            except Exception:
                pass
            time.sleep(1)
    def login(self, user="admin", pw="password"):
        self.go("/login.php"); self.fill("username", user); self.fill("password", pw); self.click("Login")
    def setup(self):
        """Create the database, log in as the default admin, set security=low."""
        self.wait_up()
        self.go("/setup.php"); self.click("create_db"); time.sleep(3)
        self.login()
        self.go("/security.php"); Select(self.d.find_element(By.NAME, "security")).select_by_value("low"); self.click("seclev_submit")
    def logout(self):
        self.go("/logout.php")
    def quit(self):
        self.d.quit()
