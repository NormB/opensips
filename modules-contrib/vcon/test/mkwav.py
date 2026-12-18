"""mkwav.py <path> [--channels N] [--ms MS] [--chop BYTES]

Write a PCM WAV (8 kHz, 16 bit) of MS milliseconds and N channels, the way a
recorder leaves it when finished.  --chop removes bytes from the end after the
headers are written, which is what an unflushed file looks like.  Prints the
core-05 content_hash of the bytes written.
"""
import argparse
import base64
import hashlib
import struct

ap = argparse.ArgumentParser()
ap.add_argument("path")
ap.add_argument("--channels", type=int, default=1)
ap.add_argument("--ms", type=int, default=1000)
ap.add_argument("--chop", type=int, default=0)
a = ap.parse_args()

frames = 8000 * a.ms // 1000
data = bytes((i * 37) & 0xFF for i in range(frames * a.channels * 2))
fmt = struct.pack("<HHIIHH", 1, a.channels, 8000, 8000 * a.channels * 2, a.channels * 2, 16)
body = b"WAVE" + b"fmt " + struct.pack("<I", 16) + fmt + b"data" + struct.pack("<I", len(data)) + data
wav = b"RIFF" + struct.pack("<I", len(body)) + body
if a.chop:
    wav = wav[:-a.chop]
with open(a.path, "wb") as f:
    f.write(wav)
digest = base64.urlsafe_b64encode(hashlib.sha512(wav).digest()).rstrip(b"=").decode()
print("sha512-" + digest)
