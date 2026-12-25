"""Asks Splunk questions over its web interface. Used by lab-status, report and the tests."""
import base64
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

ADDRESS = os.environ.get("SPLUNK_ADDRESS", "https://splunk:8089")
APP = "/servicesNS/admin/ad_attack_detection"

# Splunk makes its own certificate, which nobody can check. It never leaves this computer.
_context = ssl.create_default_context()
_context.check_hostname = False
_context.verify_mode = ssl.CERT_NONE
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=_context))


def call(path, form=None, body=None, method=None, **query):
    """Sends one request and returns the answer as text."""
    url = ADDRESS + path + ("?" + urllib.parse.urlencode(query) if query else "")
    if form is not None:
        body = urllib.parse.urlencode(form).encode()
    login = base64.b64encode(f"admin:{os.environ['SPLUNK_PASSWORD']}".encode()).decode()
    request = urllib.request.Request(url, data=body, method=method, headers={"Authorization": "Basic " + login})
    try:
        with _opener.open(request, timeout=120) as answer:
            return answer.read().decode()
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Splunk answered {error.code}: {error.read().decode()[:500]}") from None


def search(spl, earliest="0", latest="now"):
    """Runs a search and returns its rows as dictionaries."""
    if not spl.lstrip().startswith("|"):
        spl = "search " + spl
    form = {"search": spl, "earliest_time": earliest, "latest_time": latest, "output_mode": "json", "preview": "false"}
    rows = []
    for line in call(APP + "/search/v2/jobs/export", form).splitlines():
        part = json.loads(line)
        for message in part.get("messages", []):
            if message["type"] in ("ERROR", "FATAL"):
                raise RuntimeError(message["text"])
        if "result" in part:
            rows.append(part["result"])
    return rows
