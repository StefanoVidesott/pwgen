#!/usr/bin/env python3
"""Generatore deterministico di password.

Stesso master password + stesso sito (+ stesso counter/lunghezza)
=> sempre la stessa password. Password e master NON vengono salvate.
Viene tenuta solo una tabella dei siti richiesti (nome, lunghezza, counter,
simboli, data ultimo uso) in ~/.local/share/pwgen/sites.json.

Uso:
    python pwgen.py github.com
    python pwgen.py github.com -l 24 -c 2      # counter 2 per cambiare password
    python pwgen.py github.com --no-symbols    # per siti che non accettano simboli
    python pwgen.py --list                     # tabella dei siti gia' richiesti
    python pwgen.py --forget github.com        # toglie un sito dalla tabella
"""
import argparse
import getpass
import hashlib
import json
import os
import string
import sys
import tempfile
from datetime import datetime
from pathlib import Path

VERSION = "v1"  # non cambiare: altrimenti cambiano tutte le password
SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?"
SCRYPT_N = 2 ** 15  # costo CPU/RAM; non cambiare dopo l'uso
SCRYPT_R = 8
SCRYPT_P = 1
DB_PATH = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) \
    / "pwgen" / "sites.json"


def normalize_site(site: str) -> str:
    s = site.strip().lower()
    for prefix in ("https://", "http://", "www."):
        if s.startswith(prefix):
            s = s[len(prefix):]
    return s.split("/")[0]


def derive_password(master: str, site: str, length: int = 20,
                    counter: int = 1, symbols: bool = True) -> str:
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        classes.append(SYMBOLS)
    if length < len(classes):
        raise ValueError("lunghezza troppo corta")

    salt = f"pwgen:{VERSION}:{normalize_site(site)}:{counter}".encode()
    key = hashlib.scrypt(master.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R,
                         p=SCRYPT_P, maxmem=128 * 1024 * 1024, dklen=64)
    n = int.from_bytes(key, "big")  # 512 bit di entropia da consumare

    def take(k: int) -> int:
        nonlocal n
        n, r = divmod(n, k)
        return r

    alphabet = "".join(classes)
    # un carattere per classe garantito, il resto dall'alfabeto completo
    chars = [c[take(len(c))] for c in classes]
    chars += [alphabet[take(len(alphabet))] for _ in range(length - len(chars))]
    # Fisher-Yates deterministico
    for i in range(len(chars) - 1, 0, -1):
        j = take(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def load_sites() -> dict:
    try:
        return json.loads(DB_PATH.read_text())
    except FileNotFoundError:
        return {}


def save_sites(sites: dict) -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=DB_PATH.parent)  # file creato con 0600
    with os.fdopen(fd, "w") as f:
        json.dump(sites, f, indent=2, sort_keys=True)
    os.replace(tmp, DB_PATH)


def record_site(site: str, length: int, counter: int, symbols: bool) -> None:
    sites = load_sites()
    sites[normalize_site(site)] = {
        "length": length,
        "counter": counter,
        "symbols": symbols,
        "last_used": datetime.now().isoformat(timespec="seconds"),
    }
    save_sites(sites)


def print_table(sites: dict) -> None:
    if not sites:
        print("nessun sito registrato")
        return
    rows = [("SITO", "LUNG", "COUNTER", "SIMBOLI", "ULTIMO USO")]
    for name, e in sorted(sites.items()):
        rows.append((name, str(e["length"]), str(e["counter"]),
                     "si" if e["symbols"] else "no",
                     e["last_used"].replace("T", " ")))
    widths = [max(len(r[i]) for r in rows) for i in range(5)]
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("site", nargs="?", help="nome del sito, es. github.com")
    ap.add_argument("-l", "--length", type=int, default=20)
    ap.add_argument("-c", "--counter", type=int, default=1,
                    help="incrementa per ottenere una nuova password per lo stesso sito")
    ap.add_argument("--no-symbols", action="store_true")
    ap.add_argument("--list", action="store_true",
                    help="mostra la tabella dei siti richiesti")
    ap.add_argument("--forget", metavar="SITO",
                    help="rimuove un sito dalla tabella")
    args = ap.parse_args()

    if args.list:
        print_table(load_sites())
        return
    if args.forget:
        sites = load_sites()
        if sites.pop(normalize_site(args.forget), None) is None:
            sys.exit("sito non presente in tabella")
        save_sites(sites)
        return
    if not args.site:
        ap.error("serve il nome del sito (o --list / --forget)")

    master = getpass.getpass("Master password: ")
    if not master:
        sys.exit("master password vuota")
    password = derive_password(master, args.site, args.length,
                               args.counter, not args.no_symbols)
    record_site(args.site, args.length, args.counter, not args.no_symbols)
    print(password)


if __name__ == "__main__":
    main()
