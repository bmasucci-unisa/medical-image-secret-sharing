"""End-to-end tests of the practical instantiation through the Python layer.

Run from the implementation folder:  python -m pytest python/tests -q
"""

from __future__ import annotations

import os
import random
import struct
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from mss import _mss, dicom_io, scheme, synthetic  # noqa: E402

rng = random.Random(7)


@pytest.fixture(scope="module")
def keys():
    return scheme.keygen("ML-DSA-65")


def pydicom_test_files() -> list[Path]:
    from pydicom.data import get_testdata_file

    d = Path(get_testdata_file("CT_small.dcm")).parent
    return sorted(p for p in d.rglob("*") if p.is_file())


def roundtrip(data: bytes, keys, t: int, n: int, codec: str, k: int | None = None, **kw):
    pub, sec = keys
    res = scheme.share_bytes(data, t=t, n=n, secret_key=sec, image_id="test", codec=codec, **kw)
    idx = rng.sample(range(n), k or t)
    out = scheme.reconstruct_bytes([res.shares[i] for i in idx], res.signed_list, pub)
    return res, out


# ------------------------------------------------------------------ exactness
@pytest.mark.parametrize("path", pydicom_test_files(), ids=lambda p: p.name)
def test_pydicom_files_bit_exact(path, keys):
    data = path.read_bytes()
    res, out = roundtrip(data, keys, 3, 5, "jpegls")
    assert out.ok, out.error
    assert out.file_bytes == data


@pytest.mark.parametrize("codec", ["jpegls", "j2k", "htj2k", "jxl", "deflate", "none"])
@pytest.mark.parametrize("tn", [(2, 3), (4, 8), (32, 64)])
@pytest.mark.parametrize("kind", ["ct", "mr_multiframe", "us_rgb", "ct_8bit"])
def test_synthetic_bit_exact(kind, tn, codec, keys):
    if not _mss.codec_available(codec):
        pytest.skip(f"codec {codec} not built")
    data = synthetic.make_bytes(kind, seed=3)
    res, out = roundtrip(data, keys, *tn, codec)
    assert out.ok, out.error
    assert out.file_bytes == data
    assert res.info["dicom_mode"] == "split"
    if codec != "none":
        assert res.info["codec_used"] == codec
        assert res.info["z_bytes"] < res.info["file_bytes"]
    # share size = ceil(|Y| / t) + fixed overhead
    overhead = 4 + 1 + 2 + len("test") + 2 + 2 + 2 + 1 + 1 + 8 + 12 + 16 + 32 + 32 + 8
    assert res.info["share_bytes"] == -(-res.info["y_bytes"] // tn[0]) + overhead


def test_large_xray_jpegls(keys):
    data = synthetic.make_bytes("xray", seed=5)
    res, out = roundtrip(data, keys, 4, 8, "jpegls", threads=2)
    assert out.ok and out.file_bytes == data


def test_any_t_subset_works(keys):
    data = synthetic.make_bytes("mr", seed=1)
    pub, sec = keys
    res = scheme.share_bytes(data, t=3, n=6, secret_key=sec, image_id="subsets")
    import itertools
    for c in itertools.combinations(range(6), 3):
        out = scheme.reconstruct_bytes([res.shares[i] for i in c], res.signed_list, pub)
        assert out.ok and out.file_bytes == data


def test_fewer_than_t_shares_fail(keys):
    data = synthetic.make_bytes("mr", seed=1)
    res, out = roundtrip(data, keys, 5, 9, "jpegls", k=4)
    assert not out.ok and "valid shares" in out.error


def test_slh_dsa():
    pub, sec = scheme.keygen("SLH-DSA-SHA2-128f")
    data = synthetic.make_bytes("mr", seed=2)
    res, out = roundtrip(data, (pub, sec), 4, 8, "jpegls")
    assert out.ok and out.file_bytes == data


def test_length_padding_hides_compressed_length(keys):
    pub, sec = keys
    a = synthetic.make_bytes("mr", seed=1)
    b = synthetic.make_bytes("mr", seed=2)
    ra = scheme.share_bytes(a, t=4, n=8, secret_key=sec, image_id="x", pad="65536")
    rb = scheme.share_bytes(b, t=4, n=8, secret_key=sec, image_id="x", pad="65536")
    assert ra.info["z_bytes"] != rb.info["z_bytes"]
    assert len(ra.shares[0]) == len(rb.shares[0])
    out = scheme.reconstruct_bytes(ra.shares[:4], ra.signed_list, pub)
    assert out.ok and out.file_bytes == a


# ------------------------------------------------------------------ integrity
def offsets(share: bytes) -> dict:
    """Field offsets inside a serialized share (see Share::serialize)."""
    idlen = struct.unpack_from("<H", share, 5)[0]
    h = 7 + idlen
    o = {"t": h, "n": h + 2, "index": h + 4, "x": h + 6, "dispersal": h + 7, "y_len": h + 8}
    o["nonce"] = h + 16
    o["tag"] = o["nonce"] + 12
    o["kappa"] = o["tag"] + 16
    o["salt"] = o["kappa"] + 32
    o["payload"] = o["salt"] + 32 + 8
    return o


def flip(b: bytes, pos: int, mask: int = 1) -> bytes:
    a = bytearray(b)
    a[pos] ^= mask
    return bytes(a)


@pytest.fixture(scope="module")
def shared(keys):
    data = synthetic.make_bytes("ct", seed=9)
    res = scheme.share_bytes(data, t=4, n=8, secret_key=keys[1], image_id="ct-9")
    return data, res


@pytest.mark.parametrize("field", ["t", "n", "x", "dispersal", "y_len", "nonce", "tag", "kappa", "salt",
                                   "payload", "last"])
def test_modified_share_is_rejected_and_owner_named(field, shared, keys):
    data, res = shared
    shares = list(res.shares)
    o = offsets(shares[5])
    pos = len(shares[5]) - 1 if field == "last" else o[field]
    shares[5] = flip(shares[5], pos, 0x40)
    out = scheme.reconstruct_bytes(shares, res.signed_list, keys[0])
    assert out.ok and out.file_bytes == data          # the other 7 >= t shares suffice
    assert [r["claimed_index"] for r in out.rejected] == [6]
    assert 6 not in out.used and 6 not in out.accepted


def test_modified_share_among_exactly_t_gives_bottom(shared, keys):
    data, res = shared
    shares = [res.shares[i] for i in (0, 2, 4, 6)]
    shares[2] = flip(shares[2], offsets(shares[2])["payload"] + 100)
    out = scheme.reconstruct_bytes(shares, res.signed_list, keys[0])
    assert not out.ok and out.file_bytes is None
    assert [r["claimed_index"] for r in out.rejected] == [5]


def test_several_cheaters_identified(shared, keys):
    data, res = shared
    shares = list(res.shares)
    for j in (1, 3, 7):  # indices 2, 4, 8
        shares[j] = flip(shares[j], offsets(shares[j])["kappa"] + j)
    out = scheme.reconstruct_bytes(shares, res.signed_list, keys[0])
    assert out.ok and out.file_bytes == data
    assert sorted(r["claimed_index"] for r in out.rejected) == [2, 4, 8]


def test_relabelled_truncated_and_foreign_shares(shared, keys):
    data, res = shared
    pub, sec = keys
    other = scheme.share_bytes(data, t=4, n=8, secret_key=sec, image_id="ct-9")
    shares = list(res.shares)
    a = bytearray(shares[0])
    a[offsets(shares[0])["index"]] = 2           # share 1 claims to be share 2
    shares[0] = bytes(a)
    shares[1] = shares[1][:-10]                  # truncated share 2
    shares[2] = other.shares[2]                  # share 3 of another sharing
    shares.append(os.urandom(500))               # garbage
    out = scheme.reconstruct_bytes(shares, res.signed_list, pub)
    assert out.ok and out.file_bytes == data
    assert len(out.rejected) == 4
    assert sorted(out.accepted) == [4, 5, 6, 7, 8]


def test_modified_signed_list_or_wrong_key(shared, keys):
    data, res = shared
    pub, _ = keys
    lst = flip(res.signed_list, len(res.signed_list) - 50)
    out = scheme.reconstruct_bytes(res.shares, lst, pub)
    assert not out.ok and "signature" in out.error
    pub2, _ = scheme.keygen("ML-DSA-65")
    out = scheme.reconstruct_bytes(res.shares, res.signed_list, pub2)
    assert not out.ok and "signature" in out.error
    pub3, _ = scheme.keygen("ML-DSA-44")
    out = scheme.reconstruct_bytes(res.shares, res.signed_list, pub3)
    assert not out.ok


def test_digests_hide_shares(shared):
    """The published digest of a share is not the digest of its data without the salt."""
    _, res = shared
    s = res.shares[0]
    o = offsets(s)
    lst = res.signed_list
    assert _mss.sha3_256(s) in lst
    unsalted = s[:o["salt"]] + bytes(32) + s[o["salt"] + 32:]
    assert _mss.sha3_256(unsalted) not in lst


# ------------------------------------------------------------------ command line
def test_cli_end_to_end(tmp_path):
    env = dict(os.environ, PYTHONPATH=str(HERE.parent))
    py = [sys.executable, "-m", "mss"]

    def run(*args, ok=True):
        p = subprocess.run(py + list(args), env=env, capture_output=True, text=True, cwd=tmp_path)
        if ok:
            assert p.returncode == 0, p.stderr
        return p

    run("keygen", "--out", "keys")
    run("synth", "--out", "img", "--kinds", "ct")
    src = tmp_path / "img" / "synthetic_ct.dcm"
    run("share", str(src), "--out", "sh", "--t", "4", "--n", "8", "--sec", "keys/dealer.sec")
    assert len(list((tmp_path / "sh").glob("share_*.mss"))) == 8
    run("reconstruct", "--dir", "sh", "--pub", "keys/dealer.pub", "--out", "rec.dcm")
    assert (tmp_path / "rec.dcm").read_bytes() == src.read_bytes()
    # Tamper with share 2 and give only 4 shares: failure naming share 2.
    p2 = tmp_path / "sh" / "share_002.mss"
    p2.write_bytes(flip(p2.read_bytes(), 200))
    r = run("reconstruct", "sh/share_001.mss", "sh/share_002.mss", "sh/share_003.mss",
            "sh/share_004.mss", "--list", "sh/list.msl", "--pub", "keys/dealer.pub",
            "--out", "rec2.dcm", ok=False)
    assert r.returncode == 1 and "REJECTED" in r.stderr and "claims share 2" in r.stderr
    # With all shares it still works.
    run("reconstruct", "--dir", "sh", "--pub", "keys/dealer.pub", "--out", "rec3.dcm")
    assert (tmp_path / "rec3.dcm").read_bytes() == src.read_bytes()


# ------------------------------------------------------------------ systematic variant
@pytest.mark.parametrize("disp", ["systematic", "fermat"])
@pytest.mark.parametrize("tn", [(2, 3), (3, 7), (4, 8), (32, 64)])
def test_systematic_variant(tn, disp, keys):
    t, n = tn
    pub, sec = keys
    data = synthetic.make_bytes("ct", seed=4)
    res = scheme.share_bytes(data, t=t, n=n, secret_key=sec, image_id="sys", dispersal=disp)
    assert res.info["dispersal"] == disp
    subsets = {"systematic": list(range(t)), "random": rng.sample(range(n), t)}
    if n - t >= t:
        subsets["worst"] = list(range(n - t, n))
    for name, idx in subsets.items():
        out = scheme.reconstruct_bytes([res.shares[i] for i in idx], res.signed_list, pub)
        assert out.ok and out.file_bytes == data, name
        expected = sum(1 for i in idx if i < t)
        assert out.extra["systematic_used"] == expected
    # Given all n shares, the systematic ones are preferred.
    out = scheme.reconstruct_bytes(res.shares, res.signed_list, pub)
    assert out.extra["systematic_used"] == t and sorted(out.used) == list(range(1, t + 1))
    # A modified systematic share is still rejected.
    shares = list(res.shares)
    shares[0] = flip(shares[0], offsets(shares[0])["payload"] + 1)
    out = scheme.reconstruct_bytes(shares, res.signed_list, pub)
    assert [r["claimed_index"] for r in out.rejected] == [1]
    assert out.ok == (n - 1 >= t) and (not out.ok or out.file_bytes == data)


# ------------------------------------------------------------------ baselines
BASELINE_IMAGES = {
    "ct_small_16bit": lambda: dicom_io.load(
        __import__("pydicom.data", fromlist=["x"]).get_testdata_file("CT_small.dcm"))[0].pixels,
    "synthetic_ct_8bit": lambda: dicom_io.load_bytes(synthetic.make_bytes("ct_8bit", 2))[0].pixels,
    "random": lambda: os.urandom(30001),
    "all_255": lambda: bytes([255]) * 4000,
}


@pytest.mark.parametrize("img", list(BASELINE_IMAGES))
@pytest.mark.parametrize("sch", ["thien-lin", "kanso-ghebleh"])
@pytest.mark.parametrize("tn", [(2, 3), (4, 8), (30, 30), (32, 64)])
def test_baselines_roundtrip(img, sch, tn):
    t, n = tn
    pixels = BASELINE_IMAGES[img]()
    key = os.urandom(32)
    if n > _mss.baseline_max_participants(sch):
        with pytest.raises(ValueError):
            _mss.baseline_share(pixels, sch, t, n, key)
        return
    r = _mss.baseline_share(pixels, sch, t, n, key)
    idx = rng.sample(range(n), t)
    out = _mss.baseline_reconstruct([r["shares"][i] for i in idx], key)
    assert out["pixels"] == pixels


# ------------------------------------------------------------------ leakage attack
@pytest.mark.parametrize("t", [2, 3, 4, 8])
def test_kanso_ghebleh_leakage_attack(t):
    """The attack of Section 3.1 on real shares: the true block is always a
    candidate, and every value it declares determined is correct."""
    import numpy as np
    from mss import leakage
    rng = np.random.default_rng(t)
    img = np.zeros((64, 64), dtype=np.uint8)
    img[16:48, 16:48] = rng.integers(0, 256, (32, 32), dtype=np.uint8)
    pix = img.tobytes()
    v, _ = _mss.kg_encode(pix)
    v = np.frombuffer(v, dtype=np.uint8).astype(np.int64)
    vpad = np.zeros((len(v) + t - 1) // t * t, dtype=np.int64)
    vpad[: len(v)] = v
    n = min(2 * t, 30)
    key = os.urandom(32)
    res = _mss.baseline_share(pix, "kanso-ghebleh", t, n, key)
    st = leakage.attack(res["shares"], list(range(1, t)), key, truth_v=vpad)  # asserts inside
    assert 1.0 <= st["mean_N"] <= 31.0
    assert st["pixels"] == len(pix)
