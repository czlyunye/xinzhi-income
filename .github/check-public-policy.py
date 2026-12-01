"""Build a public change report from policy links already deployed in site/."""
import concurrent.futures
import datetime
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PageText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ignored = None
        self.fragments = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.ignored = tag

    def handle_endtag(self, tag):
        if tag == self.ignored:
            self.ignored = None

    def handle_data(self, data):
        if not self.ignored:
            self.fragments.append(data)

    def normalized(self):
        return " ".join(" ".join(self.fragments).split())


def fingerprint(url):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ValueError("Expected a public HTTPS link")
    req = Request(url, headers={"User-Agent": "XinzhiPolicyCheck/1.0", "Accept": "text/html"})
    with build_opener(NoRedirect()).open(req, timeout=10) as page:
        if page.headers.get_content_type() != "text/html":
            raise ValueError("Not an HTML page")
        data = page.read(2_000_001)
        encoding = page.headers.get_content_charset()
    if len(data) > 2_000_000:
        raise ValueError("Page too large")
    if not encoding:
        match = re.search(rb"""charset\s*=\s*['"]?(gb2312|gbk|gb18030)""", data[:4000], re.I)
        encoding = match[1].decode() if match else "utf-8"
    if encoding.lower() in {"gbk", "gb2312"}:
        encoding = "gb18030"
    parser = PageText()
    parser.feed(data.decode(encoding, errors="replace"))
    parser.close()
    text = parser.normalized()
    if len(text) < 150 or not re.search(r"缴|税|保险|公积金", text) or re.search(r"captcha|access denied|访问验证|人机验证|安全验证", text, re.I):
        raise ValueError("Policy text not available")
    return hashlib.sha256(text.encode()).hexdigest()


def time_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def check(source, prior, digest=fingerprint):
    url = source["url"]
    if prior.get("url") != url or not re.fullmatch("[a-f0-9]{64}", prior.get("hash") or ""):
        prior = {}
    previous = prior.get("hash")
    entry = {"url": url, "hash": previous, "lastSuccessAt": prior.get("lastSuccessAt"),
             "changedAt": prior.get("changedAt")}
    try:
        entry["hash"] = digest(url)
    except (OSError, ValueError, LookupError):
        entry.update(status="error", checkedAt=time_now())
    else:
        now = time_now()
        status = "baseline" if not previous else "unchanged" if previous == entry["hash"] else "changed"
        entry.update(status=status, checkedAt=now, lastSuccessAt=now)
        if status == "changed":
            entry["changedAt"] = now
    return source["id"], entry


def main(site, public_site):
    sources = json.loads((site / "policies.json").read_text())["sources"]
    previous = {}
    if public_site:
        try:
            req = Request(public_site.rstrip("/") + "/policy-checks.json", headers={"Cache-Control": "no-cache"})
            with build_opener(NoRedirect()).open(req, timeout=8) as response:
                previous = json.load(response)["sources"]
        except (OSError, ValueError, KeyError):
            pass
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        result = dict(pool.map(lambda s: check(s, previous.get(s["id"], {})), sources))
    report = {"generatedAt": time_now(), "sources": result}
    temp = site / "policy-checks.tmp"
    temp.write_text(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    temp.replace(site / "policy-checks.json")
    print(f"Policy checks succeeded: {sum(r['status'] != 'error' for r in result.values())}/{len(result)}")


if __name__ == "__main__":
    main(Path("site"), sys.argv[1] if len(sys.argv) > 1 else "")
