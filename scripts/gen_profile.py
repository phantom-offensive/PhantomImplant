#!/usr/bin/env python3
"""Generate include/profile.h from a Phantom C2 profile YAML.

Usage: gen_profile.py <profile.yaml> [output_header] [c2_url] [fallback_urls]
If the profile file is missing, built-in defaults are emitted.
All emitted strings (URIs, User-Agent, C2 URL list) are XOR-encoded.
"""
import os
import re
import sys

XOR_KEY = 0x4D
DEFAULT_REGISTER = "/api/v1/auth"
DEFAULT_CHECKIN = "/api/v1/status"
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
)


def parse_profile(path):
    reg, chk, ua = DEFAULT_REGISTER, DEFAULT_CHECKIN, DEFAULT_UA
    if path and os.path.isfile(path):
        try:
            text = open(path, "r", encoding="utf-8", errors="replace").read()
        except OSError:
            return reg, chk, ua

        def grab_scalar(key):
            m = re.search(r"^\s*" + re.escape(key) + r":\s*[\"']?([^\"'\n#]+)", text, re.M)
            return m.group(1).strip() if m else None

        def grab_list_first(key):
            m = re.search(r"^\s*" + re.escape(key) + r":\s*\n((?:[ \t]*-[^\n]*\n?)+)", text, re.M)
            if not m:
                return None
            items = re.findall(r"^[ \t]*-\s*[\"']?([^\"'\n#]+)", m.group(1), re.M)
            return items[0].strip() if items else None

        # Flat keys (default/microsoft/cloudflare) or nested client blocks
        # with *_uris lists (redirector profile).
        r = grab_scalar("register_uri") or grab_list_first("register_uris")
        if r:
            reg = r
        c = grab_scalar("checkin_uri") or grab_list_first("checkin_uris")
        if c:
            chk = c
        u = grab_scalar("user_agent")
        if u:
            ua = u
    return reg, chk, ua


def xor_bytes(s):
    return [b ^ XOR_KEY for b in s.encode("utf-8")]


def c_array(name, data):
    body = ", ".join("0x%02X" % b for b in data + [0])
    return "static CHAR %s[] __attribute__((unused)) = { %s };" % (name, body)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else ""
    out = sys.argv[2] if len(sys.argv) > 2 else "include/profile.h"
    c2_url = sys.argv[3].strip() if len(sys.argv) > 3 else ""
    fallback = sys.argv[4].strip() if len(sys.argv) > 4 else ""
    reg, chk, ua = parse_profile(path)
    reg_b = xor_bytes(reg)
    chk_b = xor_bytes(chk)
    ua_b = xor_bytes(ua)

    url = c2_url
    if url and fallback:
        url = url + "," + fallback

    lines = [
        "#ifndef _PROFILE_H",
        "#define _PROFILE_H",
        "",
        "// Auto-generated from %s -- do not edit by hand." % (path or "(defaults)"),
        "#define PROFILE_OVERRIDES_URIS 1",
        "",
        "#define PROFILE_USER_AGENT_LEN     %d" % len(ua_b),
        c_array("g_EncProfileUA", ua_b),
        "",
        "#define ENC_REGISTER_URI_LEN       %d" % len(reg_b),
        c_array("g_EncRegisterURI", reg_b),
        "#define ENC_CHECKIN_URI_LEN        %d" % len(chk_b),
        c_array("g_EncCheckInURI", chk_b),
        "",
    ]
    if url:
        url_b = xor_bytes(url)
        lines += [
            "#define PROFILE_C2_URL_LEN         %d" % len(url_b),
            c_array("g_EncC2URL", url_b),
            "",
        ]
    lines += ["#endif // _PROFILE_H", ""]
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", newline="\n") as f:
        f.write("\n".join(lines))
    src = os.path.basename(path) if path else "(defaults)"
    print("[profile] %s -> register=%s checkin=%s ua=encrypted url=%s"
          % (src, reg, chk, "encrypted" if url else "inline"))


if __name__ == "__main__":
    main()
