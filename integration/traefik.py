"""Exercise the local plugin with Traefik, a private test CA and loopback LDAPS."""

import concurrent.futures, http.client, http.server, json, os, pathlib, socket, socketserver, ssl, subprocess, tempfile, threading, time
from base64 import b64encode


class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        with ctx.wrap_socket(self.request, server_side=True) as conn:
            conn.settimeout(4)
            data = conn.recv(4096)
            if b"drop" in data:
                return
            if b"stall" in data:
                conn.recv(1)
                return
            code = 49 if b"reject" in data else 0
            conn.sendall(bytes([48, 12, 2, 1, 1, 97, 7, 10, 1, code, 4, 0, 4, 0]))
            conn.recv(1)


class Backend(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(500 if "Authorization" in self.headers else 204)
        self.end_headers()

    def log_message(self, *args):
        pass


def start(cls, handler):
    srv = cls(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def check(user):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=6)
    headers = (
        {"Authorization": "Basic " + b64encode((user + ":fixture").encode()).decode()}
        if user
        else {}
    )
    client.request("GET", "/", headers=headers)
    r = client.getresponse()
    r.read()
    client.close()
    return r.status


with tempfile.TemporaryDirectory() as tmp:
    path = pathlib.Path(tmp)
    link = path / "plugins-local/src/github.com/ruckus-dj/ldapAuth"
    link.parent.mkdir(parents=True)
    link.symlink_to(pathlib.Path.cwd())
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            "key",
            "-out",
            "cert",
        ],
        cwd=tmp,
        check=True,
        stderr=subprocess.DEVNULL,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(path / "cert", path / "key")
    ldaps = start(socketserver.ThreadingTCPServer, Peer)
    backend = start(http.server.ThreadingHTTPServer, Backend)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    opts = dict(
        ServerList=[
            dict(
                Url="ldaps://127.0.0.1",
                Port=ldaps,
                CertificateAuthority=(path / "cert").read_text(),
            )
        ],
        AllowedUsers=["alice"],
        BaseDN="dc=example,dc=org",
        BindTimeoutMs=1000,
        ConnectTimeoutMs=2000,
        ForwardAuthorization=False,
        LogLevel="ERROR",
    )
    conf = {
        "http": {
            "routers": {
                "test": dict(
                    rule="PathPrefix(`/`)", service="test", middlewares=["auth"]
                )
            },
            "middlewares": {"auth": {"plugin": {"ldapauth": opts}}},
            "services": {
                "test": {
                    "loadBalancer": {
                        "servers": [{"url": f"http://127.0.0.1:{backend}"}]
                    }
                }
            },
        }
    }
    (path / "conf.yaml").write_text(json.dumps(conf))
    p = subprocess.Popen(
        [
            os.environ.get("TRAEFIK", "traefik"),
            f"--entrypoints.test.address=127.0.0.1:{port}",
            "--providers.file.filename=conf.yaml",
            "--experimental.localplugins.ldapauth.modulename=github.com/ruckus-dj/ldapAuth",
            "--experimental.abortonpluginfailure=true",
            "--log.level=ERROR",
            "--global.checknewversion=false",
        ],
        cwd=tmp,
    )
    try:
        for _ in range(120):
            if p.poll() is not None:
                raise RuntimeError("Traefik exited")
            try:
                if check("") == 401:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("router not ready")
        for user, want in [
            ("alice", 204),
            ("bob", 403),
            ("reject", 401),
            ("drop", 503),
            ("stall", 503),
        ]:
            status = check(user)
            print(user, status, flush=True)
            assert status == want
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            result = list(pool.map(check, ["alice", "bob"] * 50))
            assert result == [204, 403] * 50, result
            print("100 parallel requests OK")
    finally:
        p.terminate()
        p.wait(timeout=15)
