"""Lossless secret sharing of medical images: practical instantiation.

AES-256-GCM with a fresh key per image, Shamir sharing of the key, Rabin's
IDA over GF(2^8) on the ciphertext, salted SHA3-256 digests and one
post-quantum signature (ML-DSA or SLH-DSA) over the list of digests.
The heavy lifting is done by the C++ module ``mss._mss``.
"""

try:
    from . import _mss
except ImportError as e:  # pragma: no cover
    raise ImportError(
        "the C++ module mss._mss is not built; run `cmake -S . -B build && "
        "cmake --build build` in the implementation folder (see README.md)"
    ) from e

from .scheme import (keygen, reconstruct_bytes, reconstruct_files, share_bytes,  # noqa: E402
                     share_file)

__all__ = ["_mss", "keygen", "share_bytes", "share_file", "reconstruct_bytes",
           "reconstruct_files"]
