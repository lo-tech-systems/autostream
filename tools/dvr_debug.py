#!/usr/bin/env python3
import argparse
import http.cookiejar
import json
import re
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("action", choices=("save", "restore", "list", "delete", "save-state", "restore-state"))
parser.add_argument("name", nargs="?", default="")
parser.add_argument("--url", default="http://phono.local")
args = parser.parse_args()
base = args.url.rstrip("/")
opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
with opener.open(base + "/") as response:
    page = response.read().decode("utf-8", "replace")
match = re.search(r"name='csrf-token' content='([^']+)'", page)
body = json.dumps({"args": {"action": args.action.replace("-", "_"), "name": args.name}}).encode()
request = urllib.request.Request(
    base + "/api/v1/intents/dvr.debug", data=body,
    headers={"Content-Type": "application/json", "Origin": base,
             "X-CSRF-Token": match.group(1) if match else ""})
with opener.open(request) as response:
    result = json.load(response)
print(json.dumps(result, indent=2))
raise SystemExit(0 if result.get("ok") else 1)
