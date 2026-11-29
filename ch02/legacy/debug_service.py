"""Forgotten developer debug service of NorthStar legacy host (BSCS3114 Ch.2 lab target)."""
import os
import socketserver

TOKEN = os.environ.get("FLAG_DEBUG", "FLAG{full_port_scans_find_forgotten_doors}")
BANNER = (b"NS-DEBUG/0.9 (build 2019-03-02) developer console\r\n"
          b"warning: remove before production!\r\n"
          b"token: " + TOKEN.encode() + b"\r\n> ")


class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(BANNER)
        try:
            self.request.recv(256)
            self.request.sendall(b"unknown command\r\n")
        except OSError:
            pass


socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", 31337), H).serve_forever()
