# Mechanism: Malicious Chrome extension posting browsing history to a remote server (crafted) and benign browser/extension HTTP

**Who is who:** client = 10.26.3.39 (victim browser with the extension); server = 10.26.3.50 (collector on 9200 for attack; web servers on 80 for benign). Crafted traces: addresses are fixed by the generator.

nigamaviral/Malicious-Browser-Extension extension/background.js (sendPostRequest: XHR POST, Authorization Basic, Content-Type application/json;charset=UTF-8; createRecord -> /user/data/<userid>; getHistory -> /history/data/ with "url":["<ms>:   <url>"]); a cross-origin POST from an extension background page carries Origin: chrome-extension://<id>; credentials replaced by a lab placeholder.

## attack.pcap
Roles: client = 10.26.3.39, server = 10.26.3.50

Crafted (synthetic) by `python3 gen_ext.py attack` with wire.py frame builders: createRecord POST and a history POST carrying visited search URLs.

## benign.pcap
Roles: client = 10.26.3.39, server = 10.26.3.50

Crafted (synthetic) by `python3 gen_ext.py benign` with wire.py frame builders: form POST with a web Origin, a search GET, an extension telemetry POST without page URLs, a JSON POST containing a URL from a web Origin.
