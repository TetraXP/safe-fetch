# Builds the README pictures: hero.svg, how.svg, idea.svg.
#
#   uv run --with fonttools --with brotli python media/build.py
#
# The look (colours, fonts, animation) lives in one shared file, toolkit.py, in the TetraXP profile
# repo: https://github.com/TetraXP/TetraXP/blob/main/src/toolkit.py . KIT points at the folder that
# holds it and the three font files. This file only supplies the words and numbers, and every
# number and output line comes from the real run saved in media/demo.txt.

import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("KIT", os.path.join(HERE, "../../github-profile/src")))
from toolkit import hero, steps, rows

out = lambda name: os.path.join(HERE, name)

hero(out("hero.svg"), "safe-fetch", "Fetch a stranger's link.", "Keep your doors", "shut.",
     cells=[
         (0, 0, None, [("$", "dim")]), (0, 2, 0.5, [("node example.mjs", "type")]),
         (1, 0, 3.2, [("ok       ", "red"), ("iana.org".ljust(22), "bone"), ("200, 6253 bytes", "mid")]),
         (2, 0, 4.0, [("refused  ", "half"), ("2130706433".ljust(22), "bone"), ("invalid_url", "mid")]),
         (3, 0, 4.5, [("refused  ", "half"), ("0x7f000001".ljust(22), "bone"), ("invalid_url", "mid")]),
         (4, 0, 5.0, [("refused  ", "half"), ("[::ffff:127.0.0.1]".ljust(22), "bone"), ("invalid_url", "mid")]),
         (5, 0, 5.5, [("refused  ", "half"), ("127.0.0.1.nip.io".ljust(22), "bone"), ("blocked_host", "mid")]),
     ],
     foot="XPRMTS Studio  ·  45 tests  ·  0 dependencies", loop=12,
     alt="safe-fetch: fetch a stranger's link, keep your doors shut. A real run fetches iana.org, then refuses the same forbidden address written four different ways.")

steps(out("how.svg"), [
    ("Address", "Check the address.", ("type", "iana.org")),
    ("Lookup", "Check where it leads.", ("lines", ["iana.org", "→ public ✓"])),
    ("Hops", "Check every hop.", ("lines", ["hop 1 ✓", "hop 2 ✓", "hop 3 ✓"])),
], alt="How it works: check the address, check where the name leads, check every redirect hop.")

rows(out("idea.svg"), "One address", "Six disguises, all refused", [
    ("Plain", "127.0.0.1", "strike"),
    ("As one number", "2130706433", "strike"),
    ("In hex", "0x7f000001", "strike"),
    ("In octal", "017700000001", "strike"),
    ("Inside IPv6", "[::ffff:127.0.0.1]", "strike"),
    ("Hidden in a name", "127.0.0.1.nip.io", "strike"),
], alt="One forbidden address, the machine itself, written six ways: plain, as one decimal number, in hex, in octal, inside an IPv6 address, and hidden in a public name. Each is refused.")
