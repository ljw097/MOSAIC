"""Python과 Rust 구현이 섞인 실제 네트워크 종단 간 검증.

권한 서버 3대(Python 2 + Rust 1, 임계값 2), 게이트웨이·믹스·출구를 두 구현으로 번갈아 띄운다. 그 위에서
- Python 클라이언트와 Rust 클라이언트가 출구를 통해 웹 서버에 도달하고 (양방향 바이트 검증),
- Rust가 호스팅한 .mosaic 서비스에 Python 클라이언트가, Python이 호스팅한 서비스에 Rust 클라이언트가 도달한다.
모든 경로의 패킷은 두 구현의 노드를 번갈아 지나므로, 와이어 형식·키 교환·Sphinx·조각·E2E가 실제로 호환됨을 보인다.
`rust/target/release/mosaic-rs`가 없으면 건너뛴다.
"""
import hashlib
import os
import pathlib
import re
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RS = pathlib.Path(os.environ.get("MOSAIC_RS", ROOT / "rust/target/release/mosaic-rs"))
pytestmark = pytest.mark.skipif(not RS.exists(), reason="mosaic-rs binary not built")

BLOB = os.urandom(300_000)


class _H(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = BLOB if self.path == "/blob" else f"hello {self.server.tag}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        d = self.rfile.read(n)
        body = hashlib.sha256(d).hexdigest().encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _web(tag):
    s = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    s.tag = tag
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _socks_http(socks_port, host, port, method="GET", path="/", body=b"", timeout=90):
    """최소 SOCKS5h + HTTP/1.0 클라이언트 (외부 의존성 없이)."""
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    h = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + port.to_bytes(2, "big"))
    rep = b""
    while len(rep) < 10:
        c = s.recv(10 - len(rep))
        if not c:
            break
        rep += c
    assert rep[:2] == b"\x05\x00", rep
    req = f"{method} {path} HTTP/1.0\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
    s.sendall(req)
    out = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        out += c
    s.close()
    head, _, payload = out.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.0 200") or head.startswith(b"HTTP/1.1 200"), head[:80]
    return payload


class Net:
    def __init__(self, tmp):
        self.tmp = tmp
        self.procs = []
        self.env = dict(os.environ, NO_PROXY="*", PYTHONUNBUFFERED="1")

    def spawn(self, args, name):
        log = open(self.tmp / f"{name}.log", "w+")
        p = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, env=self.env, cwd=ROOT)
        self.procs.append((p, log))
        return log

    def py(self, *a, name):
        return self.spawn([sys.executable, "-m", "mosaic", *a], name)

    def rs(self, *a, name):
        return self.spawn([str(RS), *a], name)

    def wait_for(self, log, pattern, timeout=60):
        rx = re.compile(pattern)
        end = time.time() + timeout
        while time.time() < end:
            log.seek(0)
            m = rx.search(log.read())
            if m:
                return m
            time.sleep(0.2)
        log.seek(0)
        raise AssertionError(f"timeout waiting for {pattern!r}:\n{log.read()[-3000:]}")

    def close(self):
        for p, log in self.procs:
            p.terminate()
        for p, log in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
            log.close()


@pytest.fixture(scope="module")
def net(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("mixed")
    n = Net(tmp)
    try:
        specs = []
        for i, impl in enumerate(os.environ.get("MIXED_AUTH", "py,rs,py").split(",")):
            port = _free_port()
            args = ("authority", "--key", str(tmp / f"auth{i}.key"), "--listen", f"127.0.0.1:{port}")
            log = (n.py if impl == "py" else n.rs)(*args, name=f"auth{i}-{impl}")
            specs.append(n.wait_for(log, r"authority spec: (\S+)").group(1))
        auth = [x for s in specs for x in ("--authority", s)]
        common = (*auth, "--threshold", "2")
        roles = ["gateway"] * 3 + ["mix"] * 9 + ["exit"] * 3
        for i, role in enumerate(roles):
            pat = os.environ.get("MIXED_NODES", "rs,py").split(",")
            impl = pat[i % len(pat)]
            args = ["node", "--role", role, "--key", str(tmp / f"node{i}.key"), "--listen", f"127.0.0.1:{_free_port()}",
                    *common, "--loop-rate", "1", "--downstream-rate", "30"]
            if role == "exit":
                args.append("--allow-private")
            (n.py if impl == "py" else n.rs)(*args, name=f"{role}{i}-{impl}")
        time.sleep(4)   # 노드 등록 → 합의
        n.web_port = _web("origin")
        n.svc_web_py = _web("python-hosted")
        n.svc_web_rs = _web("rust-hosted")
        log = n.py("serve", "--key", str(tmp / "svc_py.key"), "--target", f"127.0.0.1:{n.svc_web_py}", *common,
                   name="serve-py")
        n.svc_py = n.wait_for(log, r"http://([a-z2-7]+\.mosaic)/", 90).group(1)
        log = n.rs("serve", "--key", str(tmp / "svc_rs.key"), "--target", f"127.0.0.1:{n.svc_web_rs}", *common,
                   name="serve-rs")
        n.svc_rs = n.wait_for(log, r"http://([a-z2-7]+\.mosaic)/", 90).group(1)
        n.socks_py, n.socks_rs = _free_port(), _free_port()
        log = n.py(*(["-v"] if os.environ.get("MIXED_VERBOSE") else []), "client", *common, "--socks", str(n.socks_py), "--no-browser", name="client-py")
        n.wait_for(log, r"SOCKS5", 90)
        log = n.rs("client", *common, "--socks", str(n.socks_rs), "--no-browser", name="client-rs")
        n.wait_for(log, r"SOCKS5", 90)
        # 워밍업: 새로 띄운 망은 노드들의 합의가 수렴하는 첫 1~2분 동안 패킷을 잃을 수 있다.
        # 두 클라이언트가 각각 한 번 왕복에 성공한 뒤에 검증을 시작한다 (정상 상태의 호환성을 보는 테스트이므로).
        for sp in (n.socks_py, n.socks_rs):
            end = time.time() + 150
            while True:
                try:
                    _socks_http(sp, "127.0.0.1", n.web_port, timeout=30)
                    break
                except (AssertionError, OSError):
                    if time.time() > end:
                        raise
                    time.sleep(2)
        yield n
    finally:
        n.close()


@pytest.mark.parametrize("client", ["py", "rs"])
def test_exit_stream_both_directions(net, client):
    sp = net.socks_py if client == "py" else net.socks_rs
    assert _socks_http(sp, "127.0.0.1", net.web_port) == b"hello origin"
    assert _socks_http(sp, "127.0.0.1", net.web_port, path="/blob") == BLOB
    up = os.urandom(200_000)
    got = _socks_http(sp, "127.0.0.1", net.web_port, method="POST", body=up)
    assert got.decode() == hashlib.sha256(up).hexdigest()


@pytest.mark.parametrize("client,svc", [("py", "rs"), ("rs", "py"), ("rs", "rs"), ("py", "py")])
def test_mosaic_service_cross_impl(net, client, svc):
    sp = net.socks_py if client == "py" else net.socks_rs
    addr = net.svc_rs if svc == "rs" else net.svc_py
    tag = "rust-hosted" if svc == "rs" else "python-hosted"
    assert _socks_http(sp, addr, 80) == f"hello {tag}".encode()
    up = os.urandom(100_000)
    got = _socks_http(sp, addr, 80, method="POST", body=up)
    assert got.decode() == hashlib.sha256(up).hexdigest()
