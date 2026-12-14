"""Answers the two OSV API calls the page makes from the local copy of OSV's official export,
and fetches raw GitHub files through the proxy. Used only to take screenshots, because
api.osv.dev cannot be reached from the build machine."""
import json, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
sys.path.insert(0, "/home/user/build/repo-radar")
from reporadar.osv_mirror import Mirror
from reporadar.tools.osv_query import _match

mirror = Mirror(Path("/home/user/rrdata/osv_mirror.sqlite"))

class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        out = []
        for item in q["queries"]:
            eco, name, ver = item["package"]["ecosystem"], item["package"]["name"], item["version"]
            ids = [rec["id"] for rec in mirror.records_for(eco, name) if _match(eco, name, ver, rec)]
            out.append({"vulns": [{"id": i} for i in ids]} if ids else {})
        self._send(200, {"results": out})
    def do_GET(self):
        if self.path.startswith("/v1/vulns/"):
            vid = urllib.request.unquote(self.path[len("/v1/vulns/"):])
            row = mirror.conn.execute("SELECT json FROM vulns WHERE id=?", (vid,)).fetchone() if hasattr(mirror, "conn") else None
            return self._send(200, row[0].encode()) if row else self._send(404, {"message": "not found"})
        if self.path.startswith("/raw/"):
            url = "https://raw.githubusercontent.com/" + self.path[len("/raw/"):]
            try:
                with urllib.request.urlopen(url, timeout=30) as r:
                    return self._send(200, r.read(), "text/plain")
            except urllib.error.HTTPError as e:
                return self._send(e.code, {"message": "not found"})
        self._send(404, {"message": "not found"})
    def log_message(self, *a): pass

ThreadingHTTPServer(("127.0.0.1", 8787), H).serve_forever()
