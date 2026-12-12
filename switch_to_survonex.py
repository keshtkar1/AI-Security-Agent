#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
switch_to_survonex.py
---------------------
One-step migration of the project .env for the Survonex target.

WHAT IT DOES
  - Backs up your current .env to .env.bak (overwrites any old backup).
  - Removes the old target / login / selector keys (e.g. previous target values).
  - Writes the Survonex target / login / selector keys.
  - Leaves EVERYTHING ELSE untouched (AvalAI keys, ZAP config, Chrome path,
    APP_* server config, comments ...).

It is idempotent: running it twice is safe.

USAGE
  py switch_to_survonex.py

No third-party packages required (stdlib only).
"""
import pathlib
import shutil
import sys

# ---------------------------------------------------------------------
# Managed keys: these are SET by this script. Everything else is kept.
# ---------------------------------------------------------------------
SURVONEX_CONFIG = {
    "TARGET_BASE_URL": "https://my.survonex.ir",
    "TARGET_ALLOWED_ORIGINS": "https://myapi.survonex.ir",
    "TARGET_APPS": "survonex",
    "LOGIN_URL": "https://my.survonex.ir/auth",
    "AUTH_MODE": "captcha_only",
    "OTP_MODAL_TIMEOUT": "60",
    "AUTH_RESULT_WAIT_MS": "6000",
    "LOGIN_USERNAME_SELECTOR": "#username",
    "LOGIN_PASSWORD_SELECTOR": "#password",
    "LOGIN_CAPTCHA_SELECTOR": "#code",
    "LOGIN_SUBMIT_BUTTON_SELECTOR": 'form button[type="submit"]:not(.hidden)',
    "OTP_REQUEST_BUTTON_SELECTOR": "",
    "OTP_FIELD_SELECTOR": "",
    "OTP_SUBMIT_BUTTON_SELECTOR": "",
}

MANAGED_KEYS = set(SURVONEX_CONFIG.keys())

HEADER = (
    "# ============================================================\n"
    "# Survonex target / login configuration\n"
    "# (auto-written by switch_to_survonex.py - do not edit by hand;\n"
    "#  re-run the script to refresh. Your credentials are preserved\n"
    "#  above this block.)\n"
    "# ============================================================\n"
)


def extract_key(line):
    """Return the env key of a KEY=... line, or None."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if "=" not in stripped:
        return None
    key = stripped.split("=", 1)[0].strip()
    # export KEY=... is also accepted
    if key.startswith("export "):
        key = key[len("export "):].strip()
    return key if key else None


def main():
    here = pathlib.Path(__file__).resolve().parent
    env_path = here / ".env"
    backup_path = here / ".env.bak"

    if not env_path.is_file():
        # No .env at all: create a minimal one with the survonex block.
        env_path.write_text(
            HEADER
            + "".join(f"{k}={v}\n" for k, v in SURVONEX_CONFIG.items()),
            encoding="utf-8",
        )
        print("[!] No .env was found. A new one was created with the")
        print("    Survonex target/login settings, but it has NO credentials.")
        print("    Fill in AVALAI_*, ZAP_BASE_URL, ZAP_API_KEY, CHROME_PATH,")
        print("    APP_* from your previous .env before running the assessment.")
        print(f"\n[+] Written: {env_path}")
        return 0

    # Backup (overwrite previous backup).
    shutil.copy2(env_path, backup_path)

    # Read existing lines (universal newlines -> \n on read).
    original_text = env_path.read_text(encoding="utf-8")
    lines = original_text.splitlines()

    kept = []
    dropped = []
    for line in lines:
        key = extract_key(line)
        if key in MANAGED_KEYS:
            dropped.append(key)
        else:
            kept.append(line)

    # Rebuild: kept lines + a clearly marked survonex block.
    # Drop trailing blank lines, then add the block.
    while kept and kept[-1].strip() == "":
        kept.pop()

    block = HEADER + "".join(
        f"{k}={SURVONEX_CONFIG[k]}\n" for k in SURVONEX_CONFIG
    )

    new_text = "\n".join(kept) + ("\n" if kept else "") + "\n" + block

    # Write back (text mode -> CRLF on Windows, matching original platform).
    with env_path.open("w", encoding="utf-8") as f:
        f.write(new_text)

    print(f"[+] Backup saved: {backup_path}")
    print(f"[+] Updated:      {env_path}")
    print(f"    Replaced {len(dropped)} old target/login key(s): "
          f"{', '.join(sorted(dropped)) if dropped else '(none were present)'}")
    print(f"    Survonex keys written: {len(SURVONEX_CONFIG)}")
    print(f"    Preserved {len(kept)} other line(s) "
          f"(credentials / ZAP / Chrome / comments).")

    # Verify by re-reading the managed keys back.
    print("\n[verify] managed keys now in .env:")
    for line in new_text.splitlines():
        key = extract_key(line)
        if key in MANAGED_KEYS:
            print(f"    {key} = {line.split('=', 1)[1] if '=' in line else ''}")

    print("\nDone. You can now run:  py run_assessment.py")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
