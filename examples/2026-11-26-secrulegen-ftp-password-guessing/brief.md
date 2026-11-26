# Brief
Input: T1110.001 — password guessing against an FTP server: many failed logins (530 replies) from one client within a short time
ID: 230
PR: no
Issue: no
Rule intent: ATTACK (confirmed via ask_user recommended answer)
Variant: online FTP password guessing, plaintext TCP/21; server replies 530 to PASS
Threshold: ASSUMED: >=5 x 530 replies server->same client within 60 s (finalised after lab trace)
Lab: local checkout <run dir>/cyberlab/skills/cyberlab/scripts (no lease)
