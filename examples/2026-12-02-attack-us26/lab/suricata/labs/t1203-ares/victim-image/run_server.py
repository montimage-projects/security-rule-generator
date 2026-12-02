# Run the Ares Flask app (server/ares.py) on 0.0.0.0:8080 without the debug reloader.
import sys
sys.path.insert(0, "/srv/ares/server")
from ares import app
app.run(host="0.0.0.0", port=8080, debug=False, threaded=True)
