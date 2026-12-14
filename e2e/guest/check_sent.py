#!/usr/bin/env python3
"""Report what Alp put on the wire for the message with <subject>, as
key=value lines the host asserts on.

usage: check_sent.py <subject> <marker> [<text> [<attachment-sha256>]]
  <text>  must appear in a decrypted text part (e.g. non-ASCII)
  <attachment-sha256>  must match a decrypted attachment
"""
import email, email.policy, hashlib, json, os, re, subprocess, sys, time, urllib.request

GPG = "/opt/homebrew/bin/gpg"
E2E = os.path.expanduser("~/e2e")
API = "http://127.0.0.1:8025/api/v1"


def raw_message(subject):
    for _ in range(30):
        msgs = json.load(urllib.request.urlopen(f"{API}/messages"))["messages"]
        hit = [m for m in msgs if m["Subject"] == subject]
        if hit:
            return urllib.request.urlopen(f"{API}/message/{hit[0]['ID']}/raw").read().decode("utf-8", "replace")
        time.sleep(1)
    sys.exit(f"no message with subject {subject!r} reached Mailpit")


def gpg_status(home, data):
    r = subprocess.run([GPG, "--homedir", home, "--batch", "--status-fd", "2", "--decrypt"],
                       input=data.encode(), capture_output=True)
    return r.stdout.decode("utf-8", "replace"), [l for l in r.stderr.decode("utf-8", "replace").splitlines()
                                                  if l.startswith("[GNUPG:] ")]


def keyid(fpr_file):
    return open(os.path.join(E2E, fpr_file)).read().strip()


def main():
    subject, marker = sys.argv[1], sys.argv[2]
    raw = raw_message(subject)
    head = raw.split("\r\n\r\n", 1)[0] if "\r\n\r\n" in raw else raw.split("\n\n", 1)[0]
    ctype = re.search(r"(?im)^Content-Type:\s*([^;\s]+)", head)
    print("content_type=" + (ctype.group(1).lower() if ctype else "none"))
    print("plaintext_on_wire=" + str(marker in raw).lower())
    armored = re.search(r"-----BEGIN PGP MESSAGE-----.*?-----END PGP MESSAGE-----", raw, re.S)
    if armored:
        plain, status = gpg_status(os.path.join(E2E, "bob-gnupg"), armored.group(0))
        print("decrypt_ok=" + str(any(s.startswith("[GNUPG:] DECRYPTION_OKAY") for s in status)).lower())
        print("decrypted_has_marker=" + str(marker in plain).lower())
        enc_to = [s.split()[2] for s in status if s.startswith("[GNUPG:] ENC_TO ")]
        print("enc_to_count=" + str(len(enc_to)))
        print("enc_to_hidden=" + str(sum(1 for k in enc_to if set(k) == {"0"})))
        if len(sys.argv) > 3:
            texts, shas = [], []
            for part in email.message_from_string(plain, policy=email.policy.default).walk():
                if part.is_multipart():
                    continue
                if part.get_content_maintype() == "text" and not part.get_filename():
                    texts.append(part.get_content())
                else:
                    shas.append(hashlib.sha256(part.get_payload(decode=True) or b"").hexdigest())
            print("decrypted_has_text=" + str(any(sys.argv[3] in t for t in texts)).lower())
            if len(sys.argv) > 4:
                print("attachment_intact=" + str(sys.argv[4] in shas).lower())
        good = [s.split()[2] for s in status if s.startswith("[GNUPG:] VALIDSIG ")]
        print("signed_by_alice=" + str(any(f.endswith(keyid("alice.fpr")[-16:]) or f == keyid("alice.fpr") for f in good)).lower())
    elif ctype and ctype.group(1).lower() == "multipart/signed":
        b = re.search(r'boundary="?([^";\r\n]+)"?', head).group(1)
        parts = raw.split("--" + b)
        signed_part = parts[1][2:-2] if parts[1].startswith("\r\n") else parts[1][1:-1]
        sig = re.search(r"-----BEGIN PGP SIGNATURE-----.*?-----END PGP SIGNATURE-----", raw, re.S).group(0)
        home = os.path.join(E2E, "bob-gnupg")
        open(os.path.join(E2E, ".part"), "w", newline="").write(signed_part)
        open(os.path.join(E2E, ".sig"), "w").write(sig)
        r = subprocess.run([GPG, "--homedir", home, "--batch", "--status-fd", "1", "--verify",
                            os.path.join(E2E, ".sig"), os.path.join(E2E, ".part")], capture_output=True)
        print("signed_by_alice=" + str(keyid("alice.fpr") in r.stdout.decode()).lower())


if __name__ == "__main__":
    main()
