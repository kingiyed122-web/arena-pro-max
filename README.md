ARENA PRO Speed Test

Files:
- app.py: Flask app and the complete pink/red speed-test design.
- requirements.txt: Python dependencies.

Render settings:
- Build Command: pip install -r requirements.txt
- Start Command: gunicorn app:app

This version removes the admin panel, passwords, visitor logs, device fingerprinting,
and third-party IP lookup. It measures transfer speed between the visitor's browser
and this Render server. It does not measure the maximum speed of every internet route.
 