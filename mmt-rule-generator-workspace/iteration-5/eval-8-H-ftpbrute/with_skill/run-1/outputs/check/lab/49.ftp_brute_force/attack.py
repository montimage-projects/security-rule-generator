"""FTP lab client for brute force detection. MODE=attack: many failed logins (530). MODE=benign: one successful login."""
import ftplib, sys, time, string, random
host, mode = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "attack")
time.sleep(3)  # let tcpdump start
if mode == "attack":
    # Generate 15 failed login attempts with different passwords (brute force pattern)
    passwords = ["123456", "password", "admin", "qwerty", "letmein", "root", "test", "ftp",
                 "welcome", "monkey", "dragon", "master", "login", "abc123", "passw0rd"]
    for pw in passwords:
        try:
            f = ftplib.FTP(host, timeout=5)
            f.login("testuser", pw)
            print("login ok", pw)
            f.nlst()
            f.quit()
        except ftplib.error_perm as e:
            print("failed", pw, e)
        time.sleep(1)  # realistic delay between attempts
    print("ATTACK COMPLETE")
else:
    # Benign: one successful login
    try:
        f = ftplib.FTP(host, timeout=5)
        f.login("testuser", "testpass")
        print("login ok")
        f.nlst()
        f.quit()
    except ftplib.error_perm as e:
        print("failed", e)
    print("BENIGN COMPLETE")
