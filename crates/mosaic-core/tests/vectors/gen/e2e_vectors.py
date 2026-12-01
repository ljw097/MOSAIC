"""Generate a full E2E session transcript with the former Python reference implementation.

Every random value (service keys, the client's ephemeral X25519 and one-time ML-KEM keys, the server's ratchet key,
nonces) is recorded so an independent implementation can recompute and open every message.
Usage: python3 -I e2e_vectors.py <path to reference/python>
"""
import hashlib, json, os, sys
sys.path.insert(0, sys.argv[1])
from mosaic import crypto as C, e2e

seen = {"x25519": [], "mlkem": []}
counter = [0]

def det(label: bytes, n: int) -> bytes:
    counter[0] += 1
    return hashlib.shake_256(b"MOSAIC e2e vector" + label + counter[0].to_bytes(4, "big")).digest(n)

def x25519_keygen():
    sk = det(b"x", 32)
    seen["x25519"].append(sk)
    return sk, C.x25519_pub(sk)

def mlkem_keygen():
    seed = det(b"k", 64)
    seen["mlkem"].append(seed)
    from cryptography.hazmat.primitives.asymmetric import mlkem
    from cryptography.hazmat.primitives import serialization
    pk = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    return seed, pk

encaps = []
real_encaps = C.mlkem_encaps
def mlkem_encaps(pub):
    ss, ct = real_encaps(pub)
    encaps.append((ss, ct))
    return ss, ct

C.x25519_keygen, C.mlkem_keygen, C.mlkem_encaps = x25519_keygen, mlkem_keygen, mlkem_encaps
e2e.os.urandom = lambda n: det(b"n", n)

svc_x_sk, svc_x_pk = x25519_keygen()
svc_kem_seed, svc_kem_pk = mlkem_keygen()
conn = det(b"c", 16)
cli = e2e.ClientSession(conn, svc_x_pk, svc_kem_pk)
init = cli.seal(b"OPEN example.mosaic:80")
up = cli.seal(b"GET / HTTP/1.1")
srv, first = e2e.ServerSession.accept(init, svc_x_sk, svc_kem_seed)
assert first == b"OPEN example.mosaic:80"
assert srv.open(up) == b"GET / HTTP/1.1"
down_r = srv.seal(b"HTTP/1.1 200 OK")
assert cli.open(down_r) == b"HTTP/1.1 200 OK"
up2 = cli.seal(b"after ratchet, up")
assert srv.open(up2) == b"after ratchet, up"
down2 = srv.seal(b"after ratchet, down")
assert cli.open(down2) == b"after ratchet, down"
# order of keygens: svc x, svc kem, client e, client ek, server es
x = seen["x25519"]; k = seen["mlkem"]
out = {
    "conn": conn, "svc_x25519_sk": svc_x_sk, "svc_mlkem_seed": svc_kem_seed,
    "client_e_sk": x[1], "client_ek_seed": k[1], "server_es_sk": x[2],
    "ss2": encaps[0][0], "ss_kem": encaps[1][0],
    "k_up": srv.k_up, "k_down": srv.k_down, "k2_up": srv.k2_up, "k2_down": srv.k2_down,
    "init": init, "up": up, "down_r": down_r, "up2": up2, "down2": down2,
    "pt_init": b"OPEN example.mosaic:80", "pt_up": b"GET / HTTP/1.1", "pt_down_r": b"HTTP/1.1 200 OK",
    "pt_up2": b"after ratchet, up", "pt_down2": b"after ratchet, down",
}
print(json.dumps({k: v.hex() for k, v in out.items()}, indent=1))
