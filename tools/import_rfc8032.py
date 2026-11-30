"""Extract factual test-vector data from an unmodified RFC 8032 text download.

Usage: python tools\\import_rfc8032.py path\\to\\rfc8032.txt
Source: https://www.rfc-editor.org/rfc/rfc8032.txt sections 7.4 and 7.5.
"""
import json
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
text = text[text.index("7.4.  Test Vectors for Ed448\n"):]
text = text[:text.index("\n8.  Security Considerations")]
vectors = []
current = None
field = None
mapping = {"SECRET KEY:": "SecretKey", "PUBLIC KEY:": "PublicKey",
           "CONTEXT:": "Context", "SIGNATURE:": "Signature"}
for line in text.splitlines():
    line = line.strip()
    if line.startswith("-----") and line[5:]:
        current = dict(Name=line[5:], SecretKey="", PublicKey="", Message="",
                       Context="", Signature="", Prehash=False)
        vectors.append(current)
        field = None
    elif current is not None:
        if line == "Ed448ph":
            current["Prehash"] = True
        elif line in mapping:
            field = mapping[line]
        elif line.startswith("MESSAGE ("):
            field = "Message"
            current["MessageLength"] = int(re.search(r"length (\d+)", line)[1])
        elif field and re.fullmatch(r"[0-9a-f]+", line):
            current[field] += line
assert len(vectors) == 11, len(vectors)
for vector in vectors:
    assert len(bytes.fromhex(vector["SecretKey"])) == 57
    assert len(bytes.fromhex(vector["PublicKey"])) == 57
    assert len(bytes.fromhex(vector["Signature"])) == 114
    assert len(bytes.fromhex(vector["Message"])) == vector.pop("MessageLength")
output = Path(__file__).resolve().parents[1] / "tests" / "DZen.Ed448.Tests" / "Vectors" / "rfc8032.json"
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
print(f"Extracted {len(vectors)} RFC 8032 vectors.")
