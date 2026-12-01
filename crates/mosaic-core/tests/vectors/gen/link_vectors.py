"""Run a full link handshake (initiator and responder) in the former Python reference over loopback TCP and record
every random value, both handshake messages, the derived keys and one frame in each direction.
Usage: python3 -I link_vectors.py <path to reference/python>
"""
import asyncio, hashlib, json, sys
sys.path.insert(0, sys.argv[1])
from mosaic import crypto as C, wire

counter = [0]
def det(n):
    counter[0] += 1
    return hashlib.shake_256(b"MOSAIC link vector" + counter[0].to_bytes(4, "big")).digest(n)
xs = []
def x25519_keygen():
    sk = det(32); xs.append(sk); return sk, C.x25519_pub(sk)
C.x25519_keygen = x25519_keygen
real_encaps = C.mlkem_encaps
enc = []
def mlkem_encaps(pk):
    ss, ct = real_encaps(pk); enc.append(ss); return ss, ct
C.mlkem_encaps = mlkem_encaps

from cryptography.hazmat.primitives.asymmetric import mlkem
s_x_sk = det(32); s_kem_seed = det(64)
s_kem_pk = mlkem.MLKEM768PrivateKey.from_seed_bytes(s_kem_seed).public_key().public_bytes_raw()
wires = {"i2r": bytearray(), "r2i": bytearray()}

async def main():
    done = asyncio.get_running_loop().create_future()
    async def on_conn(r, w):
        link = await wire.accept(r, w, s_x_sk, s_kem_seed)
        t, body = await link.recv()
        await link.send(wire.F_DELIVER, b"responder to initiator")
        done.set_result((link, t, body))
    srv = await asyncio.start_server(on_conn, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    r, w = await asyncio.open_connection("127.0.0.1", port)
    orig_write, orig_read = w.write, r.readexactly
    def write(b): wires["i2r"].extend(b); orig_write(b)
    async def readexactly(n):
        b = await orig_read(n); wires["r2i"].extend(b); return b
    w.write, r.readexactly = write, readexactly
    link = await wire.handshake_initiator(r, w, C.x25519_pub(s_x_sk), s_kem_pk)
    await link.send(wire.F_PACKET, b"initiator to responder")
    rlink, t, body = await done
    assert t == wire.F_PACKET and body.rstrip(b"\0") == b"initiator to responder"
    t2, body2 = await link.recv()
    assert t2 == wire.F_DELIVER and rlink.binding == link.binding
    srv.close()
    return link

link = asyncio.run(main())
i2r, r2i = bytes(wires["i2r"]), bytes(wires["r2i"])
m1 = len(wire.MAGIC) + 32 + C.MLKEM_CT_LEN
out = {
    "static_x25519_sk": s_x_sk, "static_mlkem_seed": s_kem_seed, "initiator_e_sk": xs[0], "responder_e_sk": xs[1],
    "ss_kem": enc[0], "msg1": i2r[:m1], "msg2": r2i[:64], "binding": link.binding,
    "frame_i2r": i2r[m1:], "frame_r2i": r2i[64:],
    "body_i2r": b"initiator to responder", "body_r2i": b"responder to initiator",
}
assert len(out["frame_i2r"]) == wire.FRAME_CT and len(out["frame_r2i"]) == wire.FRAME_CT
print(json.dumps({k: v.hex() for k, v in out.items()}, indent=1))
