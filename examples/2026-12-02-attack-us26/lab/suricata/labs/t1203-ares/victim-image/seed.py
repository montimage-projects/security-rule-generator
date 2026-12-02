# Stand-in for the operator: queue commands for every agent that has said hello (Agent.push_command, server/models.py).
# Commands follow the dataset description (screenshot) and Ares' own help: shell commands, screenshot, upload.
import sys
import time
sys.path.insert(0, "/srv/ares/server")
from ares import app
from models import db, Agent
COMMANDS = ["whoami", "uname -a", "ls /", "screenshot", "upload /etc/hostname"]
seeded = set()
with app.app_context():
    for _ in range(120):
        db.session.remove()
        for agent in Agent.query.all():
            if agent.id not in seeded:
                for c in reversed(COMMANDS):  # get_command pops the newest first
                    agent.push_command(c)
                    time.sleep(0.01)
                seeded.add(agent.id)
        time.sleep(0.5)
