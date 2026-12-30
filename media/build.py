# Archived preview artwork. The current README uses plain text examples.
# Set KIT to TetraXP/TetraXP's src directory and FONTS to the local font directory.
# uv run --with fonttools --with brotli python media/build.py

import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("KIT", os.path.join(HERE, "../../github-profile/src")))
from toolkit import hero, steps, rows

out = lambda name: os.path.join(HERE, name)

hero(out("hero.svg"), "safe-fetch", "One redirect.", "A five-byte", "limit.",
     cells=[
         (0, 0, None, [("$", "dim")]), (0, 2, 0.5, [("node example.mjs", "type")]),
         (1, 0, 3.2, [("200 ", "mid"), ("https://example.com/docs", "bone")]),
         (2, 0, 4.0, [("redirects=1 bytes=5 ", "bone"), ("truncated=true", "red")]),
     ],
     foot="XPRMTS Studio  ·  Node.js  ·  offline example", loop=12,
     alt="The example follows one mock redirect, keeps five bytes and reports a truncated response.")

steps(out("how.svg"), [
    ("Address", "Parse the URL.", ("type", "example.com")),
    ("DNS", "Validate the answers.", ("lines", ["example.com", "→ public ✓"])),
    ("Redirect", "Repeat for /docs.", ("lines", ["GET /", "→ /docs"])),
], alt="The example checks the destination again after the redirect.")

rows(out("idea.svg"), "One address", "Six rejected inputs", [
    ("Plain", "127.0.0.1", "strike"),
    ("As one number", "2130706433", "strike"),
    ("In hex", "0x7f000001", "strike"),
    ("In octal", "017700000001", "strike"),
    ("Inside IPv6", "[::ffff:127.0.0.1]", "strike"),
    ("DNS name", "127.0.0.1.nip.io", "strike"),
], alt="Six forms of a loopback destination rejected in the archived test run.")
