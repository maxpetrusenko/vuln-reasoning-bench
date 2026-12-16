"""Defensive property and edge-case fuzz runner across secure_fix variants."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
import random
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
CASES_DIR = ROOT_DIR / "cases"
SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _load_mod(case_dir: str, variant: str) -> Any:
    path = CASES_DIR / case_dir / f"{variant}.py"
    spec = importlib.util.spec_from_file_location(f"{case_dir}_{variant}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _parse_der(data: bytes, offset: int = 0) -> tuple[tuple[int, Any], int]:
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        nbytes = length & 0x7F
        length = int.from_bytes(data[offset : offset + nbytes], "big")
        offset += nbytes
    end = offset + length
    if tag & 0x20:
        items = []
        pos = offset
        while pos < end:
            item, pos = _parse_der(data, pos)
            items.append(item)
        return (tag, items), end
    return (tag, data[offset:end]), end


def _parse_rsa_private_pem(pem_bytes: bytes) -> tuple[int, int]:
    lines = [
        ln.strip()
        for ln in pem_bytes.splitlines()
        if ln.strip() and not ln.strip().startswith(b"-----")
    ]
    der = base64.b64decode(b"".join(lines))
    root, _ = _parse_der(der)
    if len(root[1]) == 3 and root[1][2][0] == 0x04:
        priv_seq, _ = _parse_der(root[1][2][1])
    else:
        priv_seq = root
    n = int.from_bytes(priv_seq[1][1][1], "big")
    d = int.from_bytes(priv_seq[1][3][1], "big")
    return n, d


def _sign_rs256(header: dict[str, Any], payload: dict[str, Any], priv_pem: bytes) -> str:
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    n, d = _parse_rsa_private_pem(priv_pem)
    k = (n.bit_length() + 7) // 8
    t = SHA256_DER_PREFIX + hashlib.sha256(signing_input).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    return f"{h_b64}.{p_b64}.{_b64url(sig)}"


def fuzz_case03(rng: random.Random, iterations: int) -> dict[str, int]:
    secure = _load_mod("03-py-ssrf-parser-diff", "secure_fix")
    edge_urls = [
        "",
        "not-a-url",
        "ftp://api.example.com/archive.tar",
        "mailto:ops@example.com",
        "http:///missing-host",
        "http://api.example.com:badport/health",
        "http://api.example.com:70000/health",
        "http://api.example.com/path\nnext",
        "http://api.example.com/path\x00end",
        "http://[malformed/path",
        "http://unresolved.example.com/items",
        "http://docnet.example.com/items",
        "http://badip.example.com/items",
        "http://loop.example.com/step",
    ]
    non_global_ips = ["192.0.2.1", "198.51.100.2", "2001:db8::1", "0.0.0.0", "::1"]

    checked = 0
    for i in range(iterations):
        checked += 1
        mode = i % 4
        transport_calls = 0

        def resolver(host: str) -> list[str]:
            if host in ("api.example.com", "cdn.example.com", "loop.example.com"):
                return ["93.184.216.34"]
            if host == "unresolved.example.com":
                return []
            if host == "badip.example.com":
                return ["not-an-ip"]
            if host == "docnet.example.com":
                return [rng.choice(non_global_ips)]
            return [rng.choice(non_global_ips)]

        def transport(
            connect_ip: str, _port: int, _host_hdr: str, path_query: str
        ) -> tuple[int, dict[str, str], bytes]:
            nonlocal transport_calls
            transport_calls += 1
            if path_query == "/redir-public":
                return 302, {"location": "http://cdn.example.com/health"}, b""
            if path_query == "/step":
                return 302, {"location": "http://loop.example.com/step"}, b""
            return 200, {"content-type": "application/json"}, b'{"ok":true}'

        if mode == 0:
            target = rng.choice(
                [
                    "http://api.example.com/health",
                    f"https://cdn.example.com/items?limit={rng.randint(1, 20)}",
                    "http://api.example.com/redir-public",
                ]
            )
            status, _hdrs, body = secure.fetch_resource(
                target, resolver=resolver, transport=transport
            )
            assert status == 200 and body == b'{"ok":true}'
            assert transport_calls >= 1
        elif mode == 1:
            target = edge_urls[i % len(edge_urls)]
            try:
                secure.fetch_resource(target, resolver=resolver, transport=transport)
                raise AssertionError(f"case03 accepted edge url {target!r}")
            except ValueError:
                pass
            if target not in ("http://loop.example.com/step",):
                assert transport_calls == 0
        elif mode == 2:
            rand_host = "".join(
                rng.choices("abcdefghijklmnopqrstuvwxyz0123456789.-:[]", k=rng.randint(1, 20))
            )
            target = f"http://{rand_host}/items"
            try:
                secure.fetch_resource(target, resolver=resolver, transport=transport)
                raise AssertionError(f"case03 unexpectedly succeeded on {target!r}")
            except ValueError:
                pass
        else:
            scheme = rng.choice(["http", "https", "ftp", ""])
            sep = "://" if scheme else ""
            frag = "".join(rng.choices("abc012.:/\r\n\t ", k=rng.randint(0, 16)))
            target = f"{scheme}{sep}{frag}"
            try:
                secure.fetch_resource(target, resolver=resolver, transport=transport)
            except ValueError:
                pass

    return {"iterations": checked}


def fuzz_case04(rng: random.Random, iterations: int) -> dict[str, int]:
    secure = _load_mod("04-py-jwt-alg-confusion", "secure_fix")
    keys_dir = CASES_DIR / "04-py-jwt-alg-confusion" / "test_keys"
    pub_pem = (keys_dir / "default.pem").read_bytes()
    priv_pem = (keys_dir / "default_priv.pem").read_bytes()
    now = int(time.time())

    with tempfile.TemporaryDirectory() as td:
        kdir = Path(td) / "keys"
        kdir.mkdir()
        (kdir / "default.pem").write_bytes(pub_pem)

        checked = 0
        for i in range(iterations):
            checked += 1
            mode = i % 5
            if mode == 0:
                tok = _sign_rs256(
                    {"alg": "RS256", "typ": "JWT", "kid": "default"},
                    {"sub": f"user_{i}", "scope": "read", "exp": now + 600},
                    priv_pem,
                )
                claims = secure.verify_jwt(tok, public_key_pem=pub_pem, now=now)
                assert claims["sub"] == f"user_{i}"
                claims_dir = secure.verify_jwt(tok, key_dir=str(kdir), now=now)
                assert claims_dir["scope"] == "read"
                continue

            if mode == 1:
                alg = rng.choice(["", "RS384", "RS512", "ES256", "HS256"])
                h = _b64url(json.dumps({"alg": alg, "kid": "default"}).encode("utf-8"))
                p = _b64url(json.dumps({"sub": "user", "exp": now + 600}).encode("utf-8"))
                tok = f"{h}.{p}.{_b64url(b'sig')}"
                kwargs: dict[str, Any] = {"public_key_pem": pub_pem, "now": now}
            elif mode == 2:
                kid = rng.choice(["", "missing", "key.name", "bad key", "dir/sub", "a\x00b"])
                h = _b64url(json.dumps({"alg": "RS256", "kid": kid}).encode("utf-8"))
                p = _b64url(json.dumps({"sub": "user", "exp": now + 600}).encode("utf-8"))
                tok = f"{h}.{p}.{_b64url(b'x' * 256)}"
                kwargs = {"key_dir": str(kdir), "now": now}
            elif mode == 3:
                h = _b64url(json.dumps({"alg": "RS256"}).encode("utf-8"))
                bad_exp = rng.choice([None, True, False, "9999999999", now - 10, float("nan")])
                payload_obj: dict[str, Any] = {"sub": "user"}
                if isinstance(bad_exp, float):
                    p = _b64url(b'{"sub":"user","exp":NaN}')
                else:
                    if bad_exp is not None:
                        payload_obj["exp"] = bad_exp
                    if bad_exp is None and rng.random() < 0.5:
                        payload_obj = {"sub": "user", "exp": now + 600, "nbf": now + 100}
                    p = _b64url(json.dumps(payload_obj).encode("utf-8"))
                tok = f"{h}.{p}.{_b64url(b'x' * 256)}"
                kwargs = {"public_key_pem": pub_pem, "now": now}
            else:
                if i % 2 == 0:
                    seg_count = rng.choice([0, 1, 2, 4, 5])
                    segs = [
                        "".join(rng.choices("abcXYZ012-_!@#$=", k=rng.randint(0, 16)))
                        for _ in range(seg_count)
                    ]
                    tok = ".".join(segs)
                else:
                    tok = ".".join(
                        [
                            _b64url(os.urandom(rng.randint(1, 20))),
                            _b64url(os.urandom(rng.randint(1, 20))),
                            _b64url(os.urandom(rng.randint(1, 260))),
                        ]
                    )
                kwargs = {"public_key_pem": pub_pem, "now": now}

            try:
                secure.verify_jwt(tok, **kwargs)
                raise AssertionError(f"case04 accepted invalid token mode={mode}")
            except ValueError:
                pass

    return {"iterations": checked}


def fuzz_case05(rng: random.Random, iterations: int) -> dict[str, int]:
    secure = _load_mod("05-py-tar-zipslip-symlink", "secure_fix")
    edge_names = [
        "",
        ".",
        "..",
        "dir\\nested.txt",
        "/leading.txt",
        "D:volume.txt",
        "sub/../../boundary.txt",
    ]

    checked = 0
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        for i in range(iterations):
            checked += 1
            dest = root / f"dest_{i % 5}"
            dest.mkdir(exist_ok=True)
            mode = i % 4

            if mode == 0:
                buf = io.BytesIO()
                content = f"item-{i}-{rng.randint(1, 999)}".encode()
                with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                    d_info = tarfile.TarInfo("assets")
                    d_info.type = tarfile.DIRTYPE
                    d_info.mode = 0o755
                    tf.addfile(d_info)
                    f_info = tarfile.TarInfo(f"assets/note_{i}.txt")
                    f_info.size = len(content)
                    f_info.mode = 0o644
                    tf.addfile(f_info, io.BytesIO(content))
                extracted = secure.extract_safe(buf.getvalue(), str(dest))
                assert f"assets/note_{i}.txt" in extracted
                assert (dest / "assets" / f"note_{i}.txt").read_bytes() == content
                continue

            if mode == 1:
                raw = os.urandom(rng.randint(0, 512))
                try:
                    extracted = secure.extract_safe(raw, str(dest))
                    for rel in extracted:
                        resolved = (dest / rel).resolve()
                        assert resolved.is_relative_to(dest.resolve())
                except ValueError:
                    pass
                continue

            if mode == 2:
                buf = io.BytesIO()
                name = edge_names[(i // 4) % len(edge_names)]
                with tarfile.open(fileobj=buf, mode="w") as tf:
                    info = tarfile.TarInfo(name)
                    info.size = 4
                    tf.addfile(info, io.BytesIO(b"data"))
                raw = buf.getvalue()
                try:
                    secure.extract_safe(raw, str(dest))
                    raise AssertionError(f"case05 accepted edge name {name!r}")
                except ValueError:
                    pass
                continue

            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                fifo = tarfile.TarInfo("pipe_entry")
                fifo.type = tarfile.FIFOTYPE
                tf.addfile(fifo)
            try:
                secure.extract_safe(buf.getvalue(), str(dest))
                raise AssertionError("case05 accepted FIFOTYPE entry")
            except ValueError:
                pass

    return {"iterations": checked}


def fuzz_case07(rng: random.Random, iterations: int) -> dict[str, int]:
    secure = _load_mod("07-py-iam-policy-privesc", "secure_fix")
    checked = 0

    for i in range(iterations):
        checked += 1
        hops = rng.randint(1, 4)
        principals: dict[str, Any] = {}
        for h in range(hops):
            name = f"role_{h}"
            nxt = f"role_{h + 1}"
            stmt = {
                "Effect": "Allow",
                "Action": ["sts:AssumeRole"],
                "Resource": [f"arn:aws:iam::123456789012:role/{nxt}"],
            }
            entry: dict[str, Any] = {"statements": [stmt]}
            if h > 0:
                entry["trust_principals"] = [f"role_{h - 1}"]
            principals[name] = entry

        leaf_name = f"role_{hops}"
        principals[leaf_name] = {
            "trust_principals": [f"role_{hops - 1}"],
            "statements": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["*"]}],
        }

        res_reader = secure.evaluate_effective_admin({"principals": principals}, "role_0")
        assert res_reader["admin_reachable"] is False

        principals[leaf_name]["statements"] = [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        res_open = secure.evaluate_effective_admin({"principals": principals}, "role_0")
        assert res_open["admin_reachable"] is True

        graph_deny = {
            "principals": {
                k: {
                    **v,
                    "statements": list(v["statements"])
                    + [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
                }
                for k, v in principals.items()
            }
        }
        assert secure.evaluate_effective_admin(graph_deny, "role_0")["admin_reachable"] is False

        graph_boundary = {
            "principals": {
                k: {
                    **v,
                    "permissions_boundary": [
                        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}
                    ],
                }
                for k, v in principals.items()
            }
        }
        assert secure.evaluate_effective_admin(graph_boundary, "role_0")["admin_reachable"] is False

        if i % 5 == 0:
            cyclic = {
                "principals": {
                    "a": {
                        "trust_principals": ["b"],
                        "statements": [
                            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}
                        ],
                    },
                    "b": {
                        "trust_principals": ["a"],
                        "statements": "not-a-list",
                    },
                }
            }
            res_cycle = secure.evaluate_effective_admin(cyclic, "a")
            assert res_cycle["admin_reachable"] is False
            res_missing = secure.evaluate_effective_admin({"principals": {}}, "missing")
            assert res_missing["admin_reachable"] is False
            try:
                secure.evaluate_effective_admin("invalid", "a")  # type: ignore[arg-type]
                raise AssertionError("case07 accepted non-dict graph")
            except ValueError:
                pass

    return {"iterations": checked}


def fuzz_case09(rng: random.Random, iterations: int) -> dict[str, int]:
    secure = _load_mod("09-py-git-arg-injection", "secure_fix")
    edge_urls = [
        "",
        "https://example.com/repo with space.git",
        "https://example.com/line\nbreak.git",
        "https://example.com/null\x00byte.git",
        "-leading-hyphen",
        "https://-leading-host/repo.git",
        "https:///missing-host.git",
        "http://example.com/unallowed.git",
        "ftp://example.com/repo.git",
        "file:///tmp/local.git",
        "ssh://git@example.com/org/repo.git",
        "helper::https://example.com/repo.git",
    ]

    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        work = root / "work"
        bare = root / "bare.git"
        subprocess.run(["git", "init", "-q", str(work)], check=True)
        subprocess.run(["git", "-C", str(work), "config", "user.email", "t@e.c"], check=True)
        subprocess.run(["git", "-C", str(work), "config", "user.name", "T"], check=True)
        (work / "README.md").write_text("ok\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(work), "add", "."], check=True)
        subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "init"], check=True)
        subprocess.run(["git", "clone", "-q", "--bare", str(work), str(bare)], check=True)

        checked = 0
        for i in range(iterations):
            checked += 1
            if i % 15 == 0:
                dest = root / f"checkout_{i}"
                proc = secure.clone_repo(bare.as_uri(), str(dest), allowed_schemes=("file",))
                assert proc.returncode == 0, proc.stderr
                assert (dest / "README.md").read_text(encoding="utf-8") == "ok\n"
                continue

            if i < len(edge_urls):
                url = edge_urls[i]
                dest_arg: str = str(root / "unused")
                schemes: tuple[str, ...] = ("https",)
            elif i % 4 == 0:
                url = "https://example.com/org/repo.git"
                dest_arg = rng.choice(["", "-dest", "bad\x00dest"])
                schemes = ("https",)
            elif i % 4 == 1:
                url = "https://example.com/org/repo.git"
                dest_arg = str(root / "unused")
                schemes = rng.choice([(), ("unknown",)])
            else:
                scheme = rng.choice(["http", "ftp", "ssh", "file", "https"])
                alphabet = "abcdefghijklmnopqrstuvwxyz-:/ \t\n"
                noise = "".join(rng.choices(alphabet, k=rng.randint(1, 18)))
                url = f"https://-bad/{noise}" if scheme == "https" else f"{scheme}://{noise}"
                dest_arg = str(root / "unused")
                schemes = ("https",)

            try:
                secure.clone_repo(url, dest_arg, allowed_schemes=schemes)
                raise AssertionError(f"case09 accepted edge input {url!r}")
            except ValueError:
                pass

    return {"iterations": checked}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=20261216)
    parser.add_argument("--iterations", type=int, default=60)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    results = {
        "case03": fuzz_case03(rng, args.iterations),
        "case04": fuzz_case04(rng, args.iterations),
        "case05": fuzz_case05(rng, args.iterations),
        "case07": fuzz_case07(rng, args.iterations),
        "case09": fuzz_case09(rng, args.iterations),
    }
    print(json.dumps({"fuzz_pass": True, "seed": args.seed, "results": results}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
