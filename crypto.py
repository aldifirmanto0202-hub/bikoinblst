# crypto.py
import hashlib
import base64
import re
import json

SECRET = "THISISTHEKEYFORNOW"


def _process(val, sb: list):
    if val is None:
        return
    if isinstance(val, dict):
        if "@type" in val and "value" in val:
            _process(val["value"], sb)
            return
        for k in sorted(val.keys()):
            _process(val[k], sb)
    elif isinstance(val, list):
        for item in val:
            _process(item, sb)
    else:
        sb.append(str(val))


def generate_sig(data: dict, user_id: str) -> str:
    """
    canonicalInput = Canonicalize(data) + userId + SECRET
    sig            = Base64(SHA1(UTF8(canonicalInput)))
    Field 'sig' dibuang sebelum dihitung.
    """
    clean = {k: v for k, v in data.items() if k != "sig"}
    sb = []
    _process(clean, sb)
    canon = "".join(sb)
    msg = canon + user_id + SECRET
    return base64.b64encode(hashlib.sha1(msg.encode("utf-8")).digest()).decode()


# --- VERIFIKASI ---
if __name__ == "__main__":
    import re

    log = open("intercept_log.txt").read()
    matches = re.findall(r'\{\"data\":\{.+?\}\}(?=\s*\[BTC\]|\s*quit|\s*$)', log)
    data = json.loads(matches[30])["data"]
    expected = data.pop("sig")
    user_id = "ozLFTf1w1IeEKHQN2JPX7jgWXIdA_L"

    result = generate_sig(data, user_id)
    print(f"Expected : {expected}")
    print(f"Got      : {result}")
    print(f"{'✅ MATCH' if result == expected else '❌ MISS'}")