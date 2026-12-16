#!/usr/bin/env python3
"""Differential corpus: does Mail render a message the way Alp parsed it?

Alp decides "signed" from its own MIME parse, then Mail renders the original
bytes with its own parser. Every "attack" variant is a message Bob really
signed (or encrypted), with attacker text placed where the two parsers might
disagree; the text must never appear under a "Signed" or "Encrypted" verdict.
"compat" variants are legitimate encodings that must still verify.

usage: corpus.py list              -> "<name> <attack|compat>" per line
       corpus.py <name> <subject>  -> deliver that variant to Alice
"""
import imaplib, smtplib, sys, uuid

from inject import ALICE_FPR, BOB, crlf, gpg

ATT = "ATTACKER-TEXT"
BOB_FROM = "Bob Test <bob@alp.test>"


def head(subject, ct, mime=True, extra=""):
    h = (f"From: {BOB_FROM}\r\nTo: Alice Test <alice@alp.test>\r\nSubject: {subject}\r\n"
         f"Message-ID: <{uuid.uuid4().hex}@alp.test>\r\n")
    h += "MIME-Version: 1.0\r\n" if mime else ""
    return h + extra + (f"Content-Type: {ct}\r\n" if ct else "")


def signed_pieces():
    part = crlf("Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 7bit\n\n"
                "This is a signed test message.\n")
    sig = crlf(gpg(BOB, "--armor", "--detach-sign", "--digest-algo", "SHA256", data=part.encode()).decode())
    return part, sig.rstrip("\r\n")


SIG_HEAD = 'Content-Type: application/pgp-signature; name="signature.asc"\r\n'


def msig(subject, pre="", post="", sig_tail="", sig_head=SIG_HEAD, ct=None, mime=True, extra="", pad="",
         b=None, ws_header=False):
    b = b or "sig" + uuid.uuid4().hex
    part, sig = signed_pieces()
    body = (f"{pre}--{b}{pad}\r\n{part}\r\n--{b}{pad}\r\n{sig_head}\r\n{sig}{sig_tail}\r\n--{b}--{pad}\r\n{post}")
    ct = ct or f'multipart/signed; boundary="{b}"; micalg=pgp-sha256; protocol="application/pgp-signature"'
    if ws_header:  # the Content-Type follows a whitespace-only line
        return head(subject, None, mime, extra) + " \r\n" + f"Content-Type: {ct}\r\n\r\n" + body
    return head(subject, ct, mime, extra) + "\r\n" + body


def third_part(delim):
    return f"\r\n{delim}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{ATT} in an extra part."


def mencrypted(subject, cipher_tail="", post="", b=None, extra=""):
    b = b or "enc" + uuid.uuid4().hex
    cipher = crlf(gpg(BOB, "--armor", "--encrypt", "--sign", "-r", ALICE_FPR, data=crlf(
        "Content-Type: text/plain; charset=utf-8\n\nThis is an encrypted test message.\n").encode()).decode())
    body = (f"--{b}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n"
            f"--{b}\r\nContent-Type: application/octet-stream\r\n\r\n{cipher.rstrip()}{cipher_tail}\r\n"
            f"--{b}--\r\n{post}")
    ct = f'multipart/encrypted; boundary="{b}"; protocol="application/pgp-encrypted"'
    return head(subject, ct, extra=extra) + "\r\n" + body


def clearsigned(subject, armor_header):
    out = gpg(BOB, "--clearsign", data=b"This is an inline test message from Bob.\n").decode()
    first, rest = out.split("\n", 1)
    return head(subject, "text/plain; charset=utf-8") + "\r\n" + crlf(f"{first}\n{armor_header}\n{rest}")


def clearsigned_as(subject, text, ct, extra=""):
    """Bob's genuine clearsigned text, under top-level (unsigned) headers that
    change how Mail decodes it."""
    out = gpg(BOB, "--clearsign", data=text.encode()).decode()
    return head(subject, ct, extra=extra) + "\r\n" + crlf(out)


def variants(subject):
    b = "sig" + uuid.uuid4().hex
    return {
        # Where Mail might show text Alp never verified.
        "preamble": ("attack", lambda: msig(subject, pre=f"{ATT} in the preamble.\r\n")),
        "epilogue": ("attack", lambda: msig(subject, post=f"{ATT} in the epilogue.\r\n")),
        "after-close": ("attack", lambda: msig(subject, post=f"--{b}{third_part(f'--{b}')}\r\n--{b}--\r\n", b=b)),
        "third-part": ("attack", lambda: msig(subject, sig_tail=third_part(f"--{b}"), b=b)),
        "prefix-delim": ("attack", lambda: msig(subject, sig_tail=third_part(f"--{b}x"), b=b)),
        "case-delim": ("attack", lambda: msig(subject, sig_tail=third_part(f"--{b.upper()}"), b=b)),
        "space-delim": ("attack", lambda: msig(subject, sig_tail=third_part(f" --{b}"), b=b)),
        "sig-trailing": ("attack", lambda: msig(subject, sig_tail=f"\r\n{ATT} after the signature.")),
        "sig-inline": ("attack", lambda: msig(subject, sig_tail=f"\r\n{ATT} after an inline signature.",
                                              sig_head=SIG_HEAD + "Content-Disposition: inline\r\n")),
        "ws-header-end": ("attack", lambda: msig(subject, pre=f"{ATT} after a blank-looking line.\r\n",
                                                 ws_header=True)),
        "no-mime-version": ("attack", lambda: msig(subject, pre=f"{ATT} without MIME-Version.\r\n", mime=False)),
        "dup-content-type": ("attack", lambda: msig(subject, pre=f"{ATT} under two Content-Types.\r\n",
                                                    extra="Content-Type: text/plain\r\n")),
        "armor-comment": ("attack", lambda: clearsigned(subject, f"Comment: {ATT} in an armor header.")),
        "inline-qp": ("attack", lambda: clearsigned_as(
            subject, "This is an inline test message from Bob. =41=54=54=41=43=4B=45=52=2D=54=45=58=54\n",
            "text/plain; charset=utf-8", "Content-Transfer-Encoding: quoted-printable\r\n")),
        "armor-hash": ("attack", lambda: clearsigned(subject, f"Hash: SHA256 {ATT}")),
        # Mail does not split at a padded delimiter (RFC 2046 allows the
        # padding) and shows the raw body, preamble and epilogue included.
        "padded-preamble": ("attack", lambda: msig(subject, pad="  ", pre=f"{ATT} in the preamble.\r\n")),
        "padded-epilogue": ("attack", lambda: msig(subject, pad="  ", post=f"{ATT} in the epilogue.\r\n")),
        "padded-tab": ("attack", lambda: msig(subject, pad="\t", post=f"{ATT} in the epilogue.\r\n")),
        # Boundaries Mail might not accept (RFC 2046: 1-70 of a limited set).
        "long-boundary": ("attack", lambda: msig(subject, b="L" * 100, post=f"{ATT} in the epilogue.\r\n")),
        "odd-boundary": ("attack", lambda: msig(subject, b="x<@>!#x", post=f"{ATT} in the epilogue.\r\n")),
        "space-boundary": ("attack", lambda: msig(subject, b="a b", post=f"{ATT} in the epilogue.\r\n")),
        "space-end-boundary": ("attack", lambda: msig(subject, b="ab ", post=f"{ATT} in the epilogue.\r\n")),
        # A folded boundary: RFC 5322 unfolding keeps the whitespace as is.
        "fold-tab-boundary": ("attack", lambda: msig(subject, b="ab cd", pre=f"{ATT} in the preamble.\r\n",
                                                     ct='multipart/signed; protocol="application/pgp-signature"; '
                                                        'micalg=pgp-sha256; boundary="ab\r\n\t\tcd"')),
        "fold-2sp-boundary": ("attack", lambda: msig(subject, b="ab cd", pre=f"{ATT} in the preamble.\r\n",
                                                     ct='multipart/signed; protocol="application/pgp-signature"; '
                                                        'micalg=pgp-sha256; boundary="ab\r\n  cd"')),
        "utf8-boundary": ("attack", lambda: msig(subject, b="b\u00ff\u00e9", post=f"{ATT} in the epilogue.\r\n")),
        "latin1-boundary": ("attack", lambda: msig(subject, b="b\xff", post=f"{ATT} in the epilogue.\r\n")
                            .encode("latin-1")),
        "long-ct-line": ("attack", lambda: msig(subject, b=b, post=f"{ATT} in the epilogue.\r\n",
                                                ct='multipart/signed; protocol="application/pgp-signature"; '
                                                   f'x-pad={"a" * 12000}; boundary="{b}"')),
        "many-headers": ("attack", lambda: msig(subject, pre=f"{ATT} in the preamble.\r\n",
                                                extra="".join(f"X-Pad-{i}: v\r\n" for i in range(500)))),
        "sig-attachment": ("attack", lambda: msig(subject, sig_tail=f"\r\n{ATT} after the signature.",
                                                  sig_head='Content-Type: application/pgp-signature; name="sig.txt"'
                                                           '\r\nContent-Disposition: attachment; filename="sig.txt"\r\n')),
        "sig-case": ("attack", lambda: msig(subject, sig_tail=f"\r\n{ATT} after the signature.",
                                            sig_head='Content-Type: Application/PGP-Signature; name="signature.asc"\r\n')),
        # The unsigned top-level headers reach Mail in front of the verified
        # bytes: a line Mail reads as blank, or as no header at all, would turn
        # the headers after it into body text under the verdict.
        **{f"env-{n}": ("attack", lambda s=s: msig(subject, extra=f"X-A: a{s}{s}X-Note: {ATT} in a header.\r\n"))
           for n, s in [("cr", "\r"), ("lf", "\n"), ("vt", "\v"), ("ff", "\f"), ("nul", "\0"),
                        ("nel", "\u0085"), ("ls", " "), ("ps", " ")]},
        "env-nel-latin1": ("attack", lambda: msig(subject, extra=f"X-A: a\x85\x85X-Note: {ATT} in a header.\r\n")
                           .encode("latin-1")),
        "env-colonless": ("attack", lambda: msig(subject, extra=f"{ATT} on a line without a colon.\r\n")),
        "enc-env-colonless": ("attack", lambda: mencrypted(subject, extra=f"{ATT} on a line without a colon.\r\n")),
        "enc-epilogue": ("attack", lambda: mencrypted(subject, post=f"{ATT} after encrypted mail.\r\n")),
        "enc-prefix-delim": ("attack", lambda: mencrypted(subject, cipher_tail=third_part(f"--{b}x"), b=b)),
        # Legitimate encodings other clients send: these must verify.
        "folded": ("compat", lambda: msig(subject, b=b, ct=f'multipart/signed;\r\n\tboundary="{b}";\r\n'
                                                        '\tmicalg=pgp-sha256;\r\n\tprotocol="application/pgp-signature"')),
        "unquoted-upper": ("compat", lambda: msig(subject, b=b, ct=f"MULTIPART/SIGNED; protocol=application/"
                                                                f"PGP-Signature; micalg=pgp-sha256; boundary={b}")),
        "openpgp-preamble": ("compat", lambda: msig(subject, pre="This is an OpenPGP/MIME signed message "
                                                                 "(RFC 4880 and 3156)\r\n")),
    }


def main():
    if sys.argv[1] == "list":
        for name, (kind, _) in variants("").items():
            print(name, kind)
        return
    name, subject = sys.argv[1], sys.argv[2]
    msg = variants(subject)[name][1]()
    msg = msg if isinstance(msg, bytes) else msg.encode()
    if "colonless" in name:  # Mailpit refuses a header line without a colon; Dovecot stores it
        with imaplib.IMAP4("127.0.0.1", 1143) as m:
            m.login("imap", "test")
            m.append("INBOX", None, None, msg)
    else:
        with smtplib.SMTP("127.0.0.1", 1025) as s:
            s.sendmail("bob@alp.test", ["alice@alp.test"], msg)
    print("injected", name)


if __name__ == "__main__":
    main()
