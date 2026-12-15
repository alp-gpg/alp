#!/usr/bin/env python3
"""Stand-in WKD server for alp.test (advanced method), HTTPS on 127.0.0.1:443.

usage: wkd.py put <dir> <email> <binary-key-file>   publish a key for <email>
       wkd.py serve <dir>                           serve <dir>/root (as root)
Requests are logged to stdout.
"""
import hashlib, http.server, os, shutil, ssl, sys

ZBASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769"


def zbase32(data):
    bits = int.from_bytes(data, "big")
    n = len(data) * 8
    return "".join(ZBASE32[(bits >> (n - 5 * (i + 1))) & 31] for i in range(n // 5))


def put(root, email, keyfile):
    local, domain = email.lower().split("@")
    hu = os.path.join(root, "root", ".well-known", "openpgpkey", domain, "hu")
    os.makedirs(hu, exist_ok=True)
    shutil.copyfile(keyfile, os.path.join(hu, zbase32(hashlib.sha1(local.encode()).digest())))


def serve(root):
    os.chdir(os.path.join(root, "root"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(root, "leaf.crt"), os.path.join(root, "leaf.key"))
    httpd = http.server.HTTPServer(("127.0.0.1", 443), http.server.SimpleHTTPRequestHandler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


if __name__ == "__main__":
    assert zbase32(hashlib.sha1(b"joe.doe").digest()) == "iy9q119eutrkn8s1mk4r39qejnbu3n5q"  # RFC draft example
    {"put": lambda: put(*sys.argv[2:5]), "serve": lambda: serve(sys.argv[2])}[sys.argv[1]]()
