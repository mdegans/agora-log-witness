"""A governance log, a Sigsum log and its witnesses on this machine, with keys
made for one test run. Nothing here talks to anybody else."""

import base64
import hashlib
import http.server
import json
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import witness as w  # noqa: E402

govlog = w.govlog


def sha256(data):
    return hashlib.sha256(data).digest()


def ssh_string(data):
    return len(data).to_bytes(4, "big") + data


def public_line(key, rest):
    blob = ssh_string(b"ssh-ed25519") + ssh_string(key.public)
    return "ssh-ed25519 %s %s\n" % (base64.b64encode(blob).decode(), rest)


def private_file(seed):
    """The format of openssh/PROTOCOL.key, unencrypted"""
    key = w.SigningKey(seed)
    public = ssh_string(b"ssh-ed25519") + ssh_string(key.public)
    private = b"\7\7\7\7" * 2 + public + ssh_string(seed + key.public) + ssh_string(b"test")
    private += bytes(range(1, 1 + -len(private) % 8))
    data = b"openssh-key-v1\0" + ssh_string(b"none") * 2 + ssh_string(b"") + b"\0\0\0\1"
    text = base64.b64encode(data + ssh_string(public) + ssh_string(private)).decode()
    lines = "\n".join(text[i : i + 70] for i in range(0, len(text), 70))
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n" % lines


def make_chain(key, count, change_at=None):
    """`count` signed entries; `change_at` rewrites one and re-signs the rest"""
    links, prev = [], None
    for seq in range(1, count + 1):
        second = "%02d:%02d" % divmod(seq * 10, 60)
        data_hash = sha256(b"entry %d%s" % (seq, b" changed" if seq == change_at else b"")).hex()
        link = {
            "id": "GOV-2026-%04d" % seq,
            "entry_type": "council_decision",
            "created_at": "2026-01-01T00:%s.000000Z" % second,
            "attestation": {
                "envelope_version": 1,
                "chain_seq": seq,
                "prev_hash": prev,
                "data_hash": data_hash,
                "signed_at": "2026-01-01T00:%sZ" % second,
                "retroactive": False,
            },
        }
        prev = link["attestation"]["entry_hash"] = govlog.entry_hash(link)
        signed = govlog.parse_timestamp(link["attestation"]["signed_at"])[1]
        message = govlog.signed_message(bytes.fromhex(prev), signed)
        link["attestation"]["signature"] = key.sign(message).hex()
        links.append(link)
    return links


def merkle_root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << (len(leaves) - 1).bit_length() - 1
    return sha256(b"\1" + merkle_root(leaves[:k]) + merkle_root(leaves[k:]))


def merkle_path(index, leaves):
    if len(leaves) == 1:
        return []
    k = 1 << (len(leaves) - 1).bit_length() - 1
    if index < k:
        return merkle_path(index, leaves[:k]) + [merkle_root(leaves[k:])]
    return merkle_path(index - k, leaves[k:]) + [merkle_root(leaves[:k])]


class SigsumLog:
    """An honest log; set `fault` to make it another kind"""

    def __init__(self, witnesses, rate_public, domain, earlier=5):
        self.key = w.SigningKey(os.urandom(32))
        self.witnesses, self.rate_public, self.domain = witnesses, rate_public, domain
        raws = [b"somebody else's %d" % i + bytes(111) for i in range(earlier)]
        self.leaves = [sha256(b"\0" + raw) for raw in raws]
        self.others = list(self.leaves)
        self.fault, self.before_accepting, self.seen = None, 0, {}
        self.requests, self.messages = [], []
        self.raw = {sha256(b"\0" + raw): raw.hex() for raw in raws}

    def add_leaf(self, headers, body):
        self.requests.append("add-leaf")
        if self.fault == "echo":
            token = headers["sigsum-token"]
            pieces = (token, token.split()[1].upper(), token[-100:-60])
            return 500, "sigsum-token: %s / %s / %s\n" % pieces
        if self.fault == "hostile":
            return 500, "a ##[error]b ##\0[c]\n  ::error::d\n##[group]e\n"
        if self.fault in (429, 500, 302):
            return self.fault, "status %d\n::error::from the log\n" % self.fault
        fields = re.fullmatch(
            r"message=([0-9a-f]{64})\nsignature=([0-9a-f]{128})\npublic_key=([0-9a-f]{64})\n", body
        )
        if not fields:
            return 400, "bad request\n"
        message, signature, public = (bytes.fromhex(f) for f in fields.groups())
        domain, token = headers.get("sigsum-token", " ").split(" ")
        token_text = b"sigsum.org/v1/submit-token\0" + self.key.public
        if domain != self.domain or not govlog.ed25519_verify(
            self.rate_public, token_text, bytes.fromhex(token)
        ):
            return 403, "invalid token\n"
        checksum = sha256(message)
        if not govlog.ed25519_verify(public, b"sigsum.org/v1/tree-leaf\0" + checksum, signature):
            return 403, "invalid signature\n"
        leaf = sha256(b"\0" + checksum + signature + sha256(public))
        self.messages.append(message)
        self.seen[leaf] = self.seen.get(leaf, 0) + 1
        if self.seen[leaf] <= self.before_accepting or self.fault == "never":
            return 202, ""
        if leaf not in self.leaves:
            self.leaves.append(leaf)
            self.raw[leaf] = (checksum + signature + sha256(public)).hex()
        return 200, ""

    def tree_head(self):
        leaves, when = self.leaves, int(time.time())
        if self.fault == "old tree head":  # genuine, but from two hours ago
            leaves, when = self.others, when - 7200
        root = merkle_root(leaves)
        if self.fault == "wrong root":
            root = sha256(b"another tree")
        head = "sigsum.org/v1/tree/%s\n%d\n%s\n" % (
            sha256(self.key.public).hex(),
            len(leaves),
            base64.b64encode(root).decode(),
        )
        key = w.SigningKey(os.urandom(32)) if self.fault == "wrong log key" else self.key
        out = "size=%d\nroot_hash=%s\nsignature=%s\n" % (
            len(leaves),
            root.hex(),
            key.sign(head.encode()).hex(),
        )
        signers = list(self.witnesses)
        if self.fault == "one cosignature":
            signers = signers[:1]
        for i, key in enumerate(signers):
            signature = key.sign(("cosignature/v1\ntime %d\n%s" % (when, head)).encode())
            if self.fault == "false cosignatures" and i:
                signature = bytes(64)
            out += "cosignature=%s %d %s\n" % (sha256(key.public).hex(), when, signature.hex())
        if self.fault == "one witness twice":
            out += out.splitlines(True)[-1]
        return 200, out

    def inclusion(self, size, leaf):
        if self.fault == "another leaf":  # a true path, but for somebody else's entry
            leaf = self.leaves[0]
        if leaf not in self.leaves[:size]:
            return 404, "not found\n"
        index = self.leaves.index(leaf)
        path = merkle_path(index, self.leaves[:size])
        if self.fault == "bad path":
            path[0] = bytes(32)
        if self.fault == "short path":
            path.pop()
        return 200, "leaf_index=%d\n" % index + "".join("node_hash=%s\n" % n.hex() for n in path)


    def get_leaves(self, start, end):
        """At most three at a time, as a log may answer with fewer than asked"""
        out = ""
        for leaf in self.leaves[start : min(end, start + 3)]:
            raw = self.raw[leaf]
            if self.fault == "hides ours" and leaf not in self.others:
                raw = "00" * 128
            out += "leaf=%s %s %s\n" % (raw[:64], raw[64:192], raw[192:])
        return 200, out


class Standin:
    """One web server for the governance log and any number of Sigsum logs"""

    def __init__(self, logs=1):
        self.governance_key = w.SigningKey(os.urandom(32))
        self.chain = make_chain(self.governance_key, 4)
        self.served_key, self.slow = None, 0
        self.signing_seed, self.rate_seed = os.urandom(32), os.urandom(32)
        self.signing = w.SigningKey(self.signing_seed)
        self.rate = w.SigningKey(self.rate_seed)
        self.witnesses = [w.SigningKey(os.urandom(32)) for _ in range(3)]
        self.logs = [
            SigsumLog(self.witnesses, self.rate.public, "example.org") for _ in range(logs)
        ]
        standin = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, text):
                data = text.encode()
                self.send_response(status)
                if status == 302:
                    self.send_header("Location", "/elsewhere")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                match = re.fullmatch(r"/log(\d)/add-leaf", self.path)
                self.answer(*standin.logs[int(match.group(1))].add_leaf(self.headers, body))

            def do_GET(self):
                self.answer(*standin.get(self.path))

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def get(self, path):
        served = self.governance_key.public.hex()
        if path == "/gov/api/governance/log/chain" and self.slow:
            time.sleep(self.slow)
        answers = {
            "/gov/api/governance/signing-key": {"public_key": self.served_key or served},
            "/gov/api/governance/signing-keys": {"keys": [{"from_seq": 1, "public_key": served}]},
            "/gov/api/governance/log/chain": self.chain,
        }
        if path in answers:
            return 200, json.dumps(answers[path])
        match = re.fullmatch(r"/log(\d)/(.*)", path)
        if match:
            log, rest = self.logs[int(match.group(1))], match.group(2)
            log.requests.append(rest.split("/")[0])
            if rest == "get-tree-head":
                return log.tree_head()
            match = re.fullmatch(r"get-leaves/(\d+)/(\d+)", rest)
            if match:
                return log.get_leaves(int(match.group(1)), int(match.group(2)))
            match = re.fullmatch(r"get-inclusion-proof/(\d+)/([0-9a-f]{64})", rest)
            if match:
                return log.inclusion(int(match.group(1)), bytes.fromhex(match.group(2)))
        return 404, "not found\n"

    def write_repo(self, root):
        """config, keys and policy for this stand-in; the two key files' paths"""
        for folder in ("keys", "lines", "pending"):
            os.makedirs(os.path.join(root, folder), exist_ok=True)
        config = {"governance_log": self.url + "/gov", "submit_domain": "example.org"}
        policy = "".join(
            "log %s %s/log%d\n" % (log.key.public.hex(), self.url, i)
            for i, log in enumerate(self.logs)
        )
        for i, key in enumerate(self.witnesses):
            policy += "witness w%d %s\n" % (i, key.public.hex())
        policy += "group two-of-three 2 w0 w1 w2\nquorum two-of-three\n"
        files = {
            "config.json": json.dumps(config),
            "sigsum.policy": policy,
            "keys/signing-keys.pub": "# test\n" + public_line(self.signing, "valid-from=1"),
        }
        for name, text in files.items():
            with open(os.path.join(root, name), "w", encoding="ascii") as handle:
                handle.write(text)
        return private_file(self.signing_seed), private_file(self.rate_seed)
