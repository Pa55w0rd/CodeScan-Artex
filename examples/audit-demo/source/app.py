"""仅用于回环地址复现的故意脆弱样例；canary 是测试数据。"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent / "public"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        file_name = parse_qs(urlsplit(self.path).query).get("name", ["hello.txt"])[0]
        target = ROOT / file_name
        try:
            data = target.read_bytes()
        except (OSError, ValueError):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(data)

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18765), Handler).serve_forever()
