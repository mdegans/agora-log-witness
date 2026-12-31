#!/usr/bin/env python3
"""Publish the latest hash of Agora's governance log to Sigsum, once a day.

    witness.py prepare     fetch and verify the governance log, write today's
                           line under pending/
    witness.py submit      submit each pending line, collect its proof, verify
                           it, and only then save both under lines/
    witness.py dry-run     everything except submitting; changes no file
    witness.py verify      check saved lines and their proofs, offline

prepare and submit are two steps so that the line can be made public (committed)
before anything is sent. Whatever happens after that, no entry signed by our key
is without a published line, and the next run finishes what this one did not.

The very first entry can't be taken back, so only a run started by hand makes it:
until lines/ holds something, a scheduled run changes and sends nothing.

Standard library only. The governance log is checked by
verify_governance_log.py, an unchanged copy from agora-agentkit, whose Ed25519
arithmetic is also used here. Exit status is 0 only if everything asked for was
done; otherwise the last line says what is wrong.

Formats: https://git.glasklar.is/sigsum/project/documentation/-/blob/main/log.md
and doc/sigsum-proof.md and doc/policy.md in sigsum-go.
"""

import argparse
import base64
import binascii
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import signal
import sys
import tempfile
import time
import traceback
import types
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))


def _load_verifier():
    """verify_governance_log.py, by its path and from its source. The workflow
    runs `python3 -I`, which imports nothing from this folder, so no other file
    here can pass for a standard module, nor a __pycache__ for the verifier."""
    path = os.path.join(ROOT, "verify_governance_log.py")
    module = types.ModuleType("verify_governance_log")
    module.__file__ = path
    with open(path, "rb") as handle:
        exec(compile(handle.read(), path, "exec"), module.__dict__)
    return module


govlog = _load_verifier()
LEAF_NAMESPACE = b"sigsum.org/v1/tree-leaf\0"
TOKEN_NAMESPACE = b"sigsum.org/v1/submit-token\0"
MAX_RESPONSE = 1 << 20  # a tree head or an inclusion proof is a few KB
MAX_INT = 2**63 - 1
GOVERNANCE_SECONDS = 300  # for fetching and verifying the governance log, retries included
REQUEST_SECONDS = 45  # for one request to a Sigsum log, however slowly it answers
FRESH_SECONDS = 3600  # how old a cosignature may be when a log is searched
PAGE = 1000  # entries asked for at once when a log is searched


class Refuse(Exception):
    """Stop the run: its text is the sentence the owner reads"""


class LogUnavailable(Exception):
    """This Sigsum log can't do it now; the policy's next one may"""


class OutOfTime(BaseException):
    """Not an Exception, so that no handler on the way takes it for another error"""


@contextlib.contextmanager
def time_limit(seconds):
    """An overall limit. urllib's own is per read, so a server that sends a byte
    now and then could hold the job for hours."""

    def stop(*_):
        raise OutOfTime

    before = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds, 1)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def sha256(data):
    return hashlib.sha256(data).digest()


# --- What we print ---------------------------------------------------------


_private = []  # hex strings that a server may know but the public run log must not show


def defuse(text):
    """GitHub's runner also obeys `##[command]` anywhere in a line"""
    return text.replace("##[", "# #[")


def redact(text):
    """Without our submit tokens, whole or in pieces, should a server echo them"""

    def replace(match):
        digits = match.group().lower()
        known = any(digits in secret or secret in digits for secret in _private)
        return "[redacted]" if known else match.group()

    return re.sub(r"[0-9a-fA-F]{16,}", replace, text)


def clean(text, limit=2000):
    """Text from a server, made safe to print. The runner obeys lines that start
    with `::` after any spaces, so each line gets a mark in front."""
    text = redact(str(text))
    if len(text) > limit:
        text = text[:limit] + " [... %d more characters]" % (len(text) - limit)
    lines = ["".join(c if c.isprintable() else "?" for c in l) for l in text.splitlines()]
    return defuse("\n".join("    | " + line for line in lines))


def one_line(text, limit=200):
    return clean(" ".join(str(text).split()), limit).replace("    | ", "", 1)


def annotate(kind, text):
    """An `error`, `warning` or `notice`, which GitHub also shows on the run's page"""
    text = defuse(text)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for char, code in (("%", "%25"), ("\r", "%0D"), ("\n", "%0A")):
            text = text.replace(char, code)
        print("::%s::%s" % (kind, text), flush=True)
    else:
        print("%s: %s" % (kind.upper(), text), flush=True)


def say(text):
    print(defuse(text), flush=True)


# --- Ed25519 signing (RFC 8032, section 5.1) -------------------------------
#
# Python integers don't take the same time for every value, so whoever could
# time this arithmetic precisely might learn something about the key. Here it
# signs a few public messages a day on a machine that GitHub throws away
# afterwards, before any connection that depends on it. Don't reuse it in a
# server that signs what strangers send.


def _encode_point(p):
    inverse = pow(p[2], govlog._P - 2, govlog._P)
    x, y = p[0] * inverse % govlog._P, p[1] * inverse % govlog._P
    return (y | (x & 1) << 255).to_bytes(32, "little")


class SigningKey:
    def __init__(self, seed):
        digest = hashlib.sha512(seed).digest()
        scalar = int.from_bytes(digest[:32], "little")
        self._scalar = scalar & ((1 << 254) - 8) | (1 << 254)
        self._prefix = digest[32:]
        self.public = _encode_point(govlog._point_mul(self._scalar, govlog._G))

    def __repr__(self):
        return "SigningKey([REDACTED])"

    def sign(self, message):
        r = int.from_bytes(hashlib.sha512(self._prefix + message).digest(), "little")
        r %= govlog._L
        point = _encode_point(govlog._point_mul(r, govlog._G))
        k = int.from_bytes(hashlib.sha512(point + self.public + message).digest(), "little")
        s = (r + k * self._scalar) % govlog._L
        signature = point + s.to_bytes(32, "little")
        if not govlog.ed25519_verify(self.public, message, signature):
            raise Refuse("a signature we just made does not verify; nothing was sent with it")
        return signature


# --- Keys, in the formats ssh-keygen writes --------------------------------


def _ssh_string(data, at):
    if at + 4 > len(data):
        raise ValueError("it is cut short")
    end = at + 4 + int.from_bytes(data[at : at + 4], "big")
    if end > len(data):
        raise ValueError("it is cut short")
    return data[at + 4 : end], end


def _ssh_public_blob(blob):
    name, at = _ssh_string(blob, 0)
    if name != b"ssh-ed25519":
        raise ValueError("it is not an Ed25519 key")
    key, at = _ssh_string(blob, at)
    if len(key) != 32 or at != len(blob):
        raise ValueError("it is malformed")
    return key


def parse_private_key(text, what):
    """An unencrypted Ed25519 private key file as `ssh-keygen -t ed25519 -N ''`
    writes it (openssh/PROTOCOL.key). Errors never quote the text."""
    lines = [line.strip() for line in text.strip().splitlines()]
    try:
        if not any(lines):
            raise ValueError("it is empty: is the secret set in the environment?")
        if (
            lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----"
            or lines[-1] != "-----END OPENSSH PRIVATE KEY-----"
        ):
            raise ValueError(
                "it is not a whole OpenSSH private key file, from its BEGIN line to its END line"
            )
        try:
            data = base64.b64decode("".join(lines[1:-1]), validate=True)
        except binascii.Error:
            raise ValueError("its text is damaged") from None
        magic = b"openssh-key-v1\0"
        if not data.startswith(magic):
            raise ValueError("it is not an OpenSSH private key")
        cipher, at = _ssh_string(data, len(magic))
        kdf, at = _ssh_string(data, at)
        _, at = _ssh_string(data, at)
        if (cipher, kdf) != (b"none", b"none"):
            raise ValueError("it has a passphrase; this job needs a key made with -N ''")
        if data[at : at + 4] != b"\0\0\0\1":
            raise ValueError("it holds more than one key")
        public_blob, at = _ssh_string(data, at + 4)
        private, at = _ssh_string(data, at)
        if at != len(data) or private[:4] != private[4:8]:
            raise ValueError("it is damaged")
        name, at = _ssh_string(private, 8)
        if name != b"ssh-ed25519":
            raise ValueError("it is not an Ed25519 key")
        public, at = _ssh_string(private, at)
        both, at = _ssh_string(private, at)
        _comment, at = _ssh_string(private, at)
        padding = private[at:]
        key = SigningKey(both[:32])
        if (
            len(both) != 64
            or both[32:] != public
            or _ssh_public_blob(public_blob) != public
            or key.public != public
            or padding != bytes(range(1, len(padding) + 1))
        ):
            raise ValueError("its parts do not belong together")
        return key
    except ValueError as e:
        raise Refuse("the %s can't be used: %s" % (what, e)) from None


def read_private_key(path, what):
    try:
        with open(path, encoding="ascii") as handle:
            return parse_private_key(handle.read(), what)
    except (OSError, UnicodeDecodeError) as e:
        raise Refuse("the %s can't be read: %s" % (what, type(e).__name__)) from None


class KeyList:
    """keys/signing-keys.pub: who may sign the line for which position"""

    def __init__(self, text):
        self.keys = []  # (valid_from, public key), oldest first
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            match = re.fullmatch(
                r"ssh-ed25519 ([A-Za-z0-9+/=]+) valid-from=([1-9][0-9]{0,18})", line.strip()
            )
            try:
                if match is None:
                    raise ValueError('the form is "ssh-ed25519 AAAA... valid-from=1"')
                public = _ssh_public_blob(base64.b64decode(match.group(1), validate=True))
            except ValueError as e:
                raise Refuse("keys/signing-keys.pub, line %d: %s" % (number, e)) from None
            start = int(match.group(2))
            if self.keys and start <= self.keys[-1][0]:
                raise Refuse(
                    "keys/signing-keys.pub, line %d: valid-from must be larger than "
                    "the key's before it" % number
                )
            if public in [key for _, key in self.keys]:
                raise Refuse("keys/signing-keys.pub, line %d: this key is listed twice" % number)
            self.keys.append((start, public))
        if self.keys and self.keys[0][0] != 1:
            raise Refuse("keys/signing-keys.pub: the first key must say valid-from=1")

    def at(self, position):
        for start, public in reversed(self.keys):
            if start <= position:
                return public
        raise Refuse("keys/signing-keys.pub lists no signing key yet; SETUP.md says how to add it")

    def lists(self, public):
        return public in [key for _, key in self.keys]

    def waits(self, position):
        """The newest key's first position, if it is the one after `position`,
        the log's latest. One further on is refused: it is more likely a slip,
        and waiting for it could take months without anybody noticing."""
        newest = self.keys[-1][0] if self.keys else 0
        if newest > position + 1:
            raise Refuse(
                "keys/signing-keys.pub lists the newest key from position %d, but the governance "
                "log is only at %d. Is the number right? A new key can start at %d at the latest"
                % (newest, position, position + 1)
            )
        return newest if newest > position else None

    def replaced(self, public, position):
        """Whether the newest key should sign here and `public` is an older one"""
        return position >= self.keys[-1][0] and public != self.keys[-1][1]


# --- The trust policy (sigsum-go, doc/policy.md) ----------------------------


class Policy:
    """Which logs and witnesses count, and how many witnesses are enough"""

    def __init__(self, text):
        self.logs = []  # (public key, url or None), in the file's order
        self.witnesses = {}  # key hash -> (name, public key)
        self._groups = {}  # name -> (threshold, members); a witness has no members
        self._quorum = None
        for number, line in enumerate(text.splitlines(), 1):
            words = line.split()
            if not words or words[0].startswith("#"):
                continue
            try:
                self._read(words)
            except (ValueError, IndexError) as e:
                raise Refuse("the policy file, line %d: %s" % (number, e or "too short")) from None
        if self._quorum is None or not self.logs:
            raise Refuse("the policy file must name a log and a quorum")

    @staticmethod
    def _key(word):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", word):
            raise ValueError("a public key must be 64 hex digits")
        return bytes.fromhex(word)

    def _define(self, name, value):
        if name == "none" or name in self._groups:
            raise ValueError("the name %s is taken" % name)
        self._groups[name] = value

    def _read(self, words):
        kind = words[0]
        if kind == "log" and len(words) in (2, 3):
            key = self._key(words[1])
            if key in [k for k, _ in self.logs]:
                raise ValueError("this log is listed twice")
            self.logs.append((key, words[2] if len(words) == 3 else None))
        elif kind == "witness" and len(words) in (3, 4):
            key = self._key(words[2])
            if sha256(key) in self.witnesses:
                raise ValueError("this witness is listed twice")
            self._define(words[1], None)
            self.witnesses[sha256(key)] = (words[1], key)
        elif kind == "group" and len(words) >= 4:
            members = words[3:]
            if len(set(members)) != len(members) or any(m not in self._groups for m in members):
                raise ValueError("a member is unknown or named twice")
            k = {"any": 1, "all": len(members)}.get(words[2])
            k = int(words[2]) if k is None else k
            if not 1 <= k <= len(members):
                raise ValueError("the threshold is out of range")
            if any(m in group[1] for group in self._groups.values() if group for m in members):
                raise ValueError("a member already belongs to another group")
            self._define(words[1], (k, members))
        elif kind == "quorum" and len(words) == 2:
            if self._quorum is not None:
                raise ValueError("there is more than one quorum")
            if words[1] == "none":
                raise ValueError("a policy without witnesses proves too little; name a quorum")
            if words[1] not in self._groups:
                raise ValueError("the quorum is not defined above it")
            self._quorum = words[1]
        else:
            raise ValueError("not understood")

    def log(self, key_hash):
        for key, _ in self.logs:
            if sha256(key) == key_hash:
                return key
        raise Refuse("the proof is from a log that the policy file does not list")

    def enough(self, names):
        def met(name):
            group = self._groups[name]
            if group is None:
                return name in names
            return sum(met(member) for member in group[1]) >= group[0]

        return met(self._quorum)


# --- Sigsum's text formats --------------------------------------------------


class Reader:
    """`key=value` lines, in a fixed order. Nothing is read leniently."""

    def __init__(self, text):
        if text and not text.endswith("\n"):
            raise ValueError("its last line is cut short")
        self.lines = text.split("\n")[:-1]
        self.at = 0

    def next_is(self, key):
        return self.at < len(self.lines) and self.lines[self.at].startswith(key + "=")

    def value(self, key, pattern):
        if not self.next_is(key):
            raise ValueError("no %s where one belongs" % key)
        match = re.fullmatch(pattern, self.lines[self.at][len(key) + 1 :])
        if match is None:
            raise ValueError("%s is malformed" % key)
        self.at += 1
        return match.groups()

    def number(self, key):
        return _number(self.value(key, NUMBER)[0])

    def hex(self, key, digits):
        return bytes.fromhex(self.value(key, "([0-9a-fA-F]{%d})" % digits)[0])

    def empty(self):
        if self.at >= len(self.lines) or self.lines[self.at] != "":
            raise ValueError("no empty line where one belongs")
        self.at += 1

    def end(self):
        if self.at != len(self.lines):
            raise ValueError("there is something after its end")


NUMBER = "(0|[1-9][0-9]{0,18})"


def _number(text):
    if int(text) > MAX_INT:
        raise ValueError("a number is too large")
    return int(text)


class TreeHead:
    """A log's signed tree head with its witnesses' cosignatures"""

    def __init__(self, reader):
        self.size = reader.number("size")
        self.root = reader.hex("root_hash", 64)
        self.signature = reader.hex("signature", 128)
        self.cosignatures = {}  # key hash -> (time, signature)
        while reader.next_is("cosignature"):
            key_hash, when, signature = reader.value(
                "cosignature", "([0-9a-fA-F]{64}) %s ([0-9a-fA-F]{128})" % NUMBER
            )
            key_hash = bytes.fromhex(key_hash)
            if key_hash in self.cosignatures:
                raise ValueError("a witness is named twice")
            self.cosignatures[key_hash] = (_number(when), bytes.fromhex(signature))

    def text(self):
        out = "size=%d\nroot_hash=%s\nsignature=%s\n" % (
            self.size,
            self.root.hex(),
            self.signature.hex(),
        )
        for key_hash, (when, signature) in self.cosignatures.items():
            out += "cosignature=%s %d %s\n" % (key_hash.hex(), when, signature.hex())
        return out

    def signed_text(self, log_key):
        return "sigsum.org/v1/tree/%s\n%d\n%s\n" % (
            sha256(log_key).hex(),
            self.size,
            base64.b64encode(self.root).decode(),
        )

    def signed_by_log(self, log_key):
        message = self.signed_text(log_key).encode("ascii")
        return govlog.ed25519_verify(log_key, message, self.signature)

    def witnessed_by(self, log_key, policy):
        """The policy's witnesses whose cosignature verifies: name -> time.
        Others are ignored, as Sigsum's own tool does."""
        found = {}
        for key_hash, (when, signature) in self.cosignatures.items():
            if key_hash in policy.witnesses:
                name, key = policy.witnesses[key_hash]
                message = "cosignature/v1\ntime %d\n%s" % (when, self.signed_text(log_key))
                if govlog.ed25519_verify(key, message.encode("ascii"), signature):
                    found[name] = when
        return found


def read_inclusion(reader):
    index = reader.number("leaf_index")
    path = []
    while reader.next_is("node_hash"):
        path.append(reader.hex("node_hash", 64))
    return index, path


def root_from_path(leaf_hash, index, size, path):
    """The root an inclusion path leads to (RFC 9162, 2.1.3.2), or None"""
    if index >= size:
        return None
    fn, sn, r = index, size - 1, leaf_hash
    for node in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = sha256(b"\1" + node + r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = sha256(b"\1" + r + node)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


class Proof:
    """A Sigsum proof, version 2 (doc/sigsum-proof.md)"""

    def __init__(self, log_hash, key_hash, signature, tree, index=0, path=()):
        self.log_hash, self.key_hash, self.signature = log_hash, key_hash, signature
        self.tree, self.index, self.path = tree, index, list(path)

    @classmethod
    def parse(cls, text):
        reader = Reader(text)
        if reader.number("version") != 2:
            raise ValueError("it is not a version 2 proof")
        log_hash = reader.hex("log", 64)
        key_hash, signature = reader.value("leaf", "([0-9a-fA-F]{64}) ([0-9a-fA-F]{128})")
        reader.empty()
        tree = TreeHead(reader)
        index, path = 0, []
        if tree.size > 1:
            reader.empty()
            index, path = read_inclusion(reader)
        reader.end()
        return cls(log_hash, bytes.fromhex(key_hash), bytes.fromhex(signature), tree, index, path)

    def text(self):
        out = "version=2\nlog=%s\nleaf=%s %s\n\n%s" % (
            self.log_hash.hex(),
            self.key_hash.hex(),
            self.signature.hex(),
            self.tree.text(),
        )
        if self.tree.size > 1:
            out += "\nleaf_index=%d\n" % self.index
            out += "".join("node_hash=%s\n" % node.hex() for node in self.path)
        return out

    def verify(self, message, public_key, policy):
        """The six steps of doc/sigsum-proof.md. Returns the witnesses that
        cosigned, with their times, or raises Refuse."""
        checksum = sha256(message)
        log_key = policy.log(self.log_hash)
        if self.key_hash != sha256(public_key):
            raise Refuse("the entry was not signed by the key listed for this position")
        if not govlog.ed25519_verify(public_key, LEAF_NAMESPACE + checksum, self.signature):
            raise Refuse("our signature in the proof is not over this line")
        if not self.tree.signed_by_log(log_key):
            raise Refuse("the log's signature on its tree head is not valid")
        witnesses = self.tree.witnessed_by(log_key, policy)
        if not policy.enough(witnesses):
            raise Refuse(
                "too few valid witness cosignatures: %d of the policy's witnesses signed"
                % len(witnesses)
            )
        leaf_hash = sha256(b"\0" + checksum + self.signature + self.key_hash)
        if root_from_path(leaf_hash, self.index, self.tree.size, self.path) != self.tree.root:
            raise Refuse("the inclusion proof does not lead from our entry to the log's root hash")
        return witnesses


# --- The files --------------------------------------------------------------


class Repo:
    def __init__(self, root=ROOT):
        self.root = root
        try:
            config = json.loads(self.read("config.json"))
            self.governance_log = config["governance_log"]
            self.domain = config["submit_domain"]
            if not isinstance(self.governance_log, str) or not isinstance(self.domain, str):
                raise ValueError("not text")
        except (KeyError, TypeError, ValueError) as e:
            raise Refuse("config.json can't be used: %s" % e) from None
        check_url(self.governance_log)
        if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", self.domain):
            raise Refuse("config.json: submit_domain is not a domain name")
        self.keys = KeyList(self.read("keys/signing-keys.pub"))
        self.policy = Policy(self.read("sigsum.policy"))
        for _, url in self.policy.logs:
            if url is not None:
                check_url(url)

    def read(self, name):
        try:
            with open(os.path.join(self.root, name), encoding="utf-8", newline="") as handle:
                return handle.read()
        except (OSError, UnicodeDecodeError) as e:
            raise Refuse("%s can't be read: %s" % (name, e)) from None

    def pending_name(self, date):
        return "pending/%s.line" % date

    def saved_name(self, date, kind):
        return "lines/%s/%s.%s" % (date[:4], date, kind)

    def exists(self, name):
        return os.path.exists(os.path.join(self.root, name))

    def _dates(self, folder, kinds):
        found = set()
        for name in os.listdir(folder) if os.path.isdir(folder) else []:
            match = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2})\.(%s)" % kinds, name)
            if match:
                found.add(match.group(1))
        return found

    def pending(self):
        return sorted(self._dates(os.path.join(self.root, "pending"), "line"))

    def saved(self):
        """Every date with a line or a proof"""
        top, dates = os.path.join(self.root, "lines"), set()
        for year in os.listdir(top) if os.path.isdir(top) else []:
            dates |= self._dates(os.path.join(top, year), "line|proof")
        return sorted(dates)

    def verify_saved(self, date):
        """Check a saved line and proof; (line, position, witnesses)"""
        try:
            line = self.read(self.saved_name(date, "line"))
            position, _, _ = strict_line(line)
            proof = parse_proof(self.read(self.saved_name(date, "proof")))
            witnesses = proof.verify(sha256(line.encode()), self.keys.at(position), self.policy)
        except Refuse as e:
            raise Refuse("%s: %s" % (self.saved_name(date, "proof"), e)) from None
        return line, position, witnesses

    def write(self, name, text):
        """All of the file or nothing of it"""
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".tmp", "w", encoding="ascii", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(path + ".tmp", path)

    def save(self, date, line, text):
        """The text that is written is the text that is checked, and the
        pending line goes last, so an interruption leaves work, not a gap."""
        position, _, _ = strict_line(line)
        parse_proof(text).verify(sha256(line.encode()), self.keys.at(position), self.policy)
        self.write(self.saved_name(date, "line"), line)
        self.write(self.saved_name(date, "proof"), text)
        self.verify_saved(date)
        os.unlink(os.path.join(self.root, self.pending_name(date)))


def strict_line(text):
    """A head line with its line feed: these exact bytes are what is hashed"""
    try:
        if not text.endswith("\n"):
            raise govlog.InputError("the line feed at its end is missing")
        return govlog.parse_head_line(text)
    except govlog.InputError as e:
        raise Refuse("not a head line: %s" % one_line(e)) from None


def parse_proof(text):
    try:
        return Proof.parse(text)
    except ValueError as e:
        raise Refuse("not a Sigsum proof: %s" % e) from None


# --- The governance log -----------------------------------------------------


def governance_head(repo, held):
    try:
        with time_limit(GOVERNANCE_SECONDS):
            return _governance_head(repo, held)
    except OutOfTime:
        raise Refuse(
            "the governance log at %s did not arrive within %d seconds; nothing was submitted"
            % (repo.governance_log, GOVERNANCE_SECONDS)
        ) from None


def _governance_head(repo, held, attempts=3, pause=20):
    """The line for the log's latest entry, from a log that verifies whole and
    still holds every line in `held`. The judgement is the verifier's own: this
    runs its command line."""
    with tempfile.TemporaryDirectory() as scratch:
        arguments = ["--url", repo.governance_log, "--head-line"]
        if held:
            path = os.path.join(scratch, "held")
            with open(path, "w", encoding="ascii", newline="") as handle:
                handle.write("".join(held))
            arguments += ["--check-head", path]
        for attempt in range(1, attempts + 1):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = govlog.main(arguments)
            if code != 2 or attempt == attempts:
                break
            say("The governance log could not be read; trying again.\n%s" % clean(err.getvalue()))
            time.sleep(pause)
    if err.getvalue():
        say("The verifier says:\n%s" % clean(err.getvalue(), 20000))
    if code == 2:
        raise Refuse(
            "the governance log at %s could not be read; nothing was submitted" % repo.governance_log
        )
    if code != 0:
        for sentence in ("THE LOG WAS REWRITTEN", "the log ends at position", "do not chain"):
            if held and sentence in err.getvalue():
                raise Refuse(
                    "THE GOVERNANCE LOG NO LONGER HOLDS A LINE WE PUBLISHED (%s). Nothing was "
                    "submitted. Either its history was changed, or it was restored from an old "
                    "backup. Find out which before running this again" % sentence
                )
        raise Refuse("the governance log does not verify; nothing was submitted")
    line = out.getvalue()
    strict_line(line)
    return line


# --- The Sigsum log ---------------------------------------------------------


def check_url(url):
    parts = urllib.parse.urlsplit(url)
    local = parts.scheme == "http" and parts.hostname == "127.0.0.1"  # the tests
    if not (parts.scheme == "https" and parts.hostname) and not local:
        raise Refuse("%s: only https addresses are used" % one_line(url))


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect is then an ordinary error status


_opener = urllib.request.build_opener(_NoRedirects)


def http(url, body=None, headers=None):
    """(status, text). A connection that fails is status 0."""
    try:
        with time_limit(REQUEST_SECONDS):
            return _http(url, body, headers, min(30, REQUEST_SECONDS))
    except OutOfTime:
        return 0, "no whole answer within %d seconds" % REQUEST_SECONDS


def _http(url, body, headers, timeout):
    request = urllib.request.Request(
        url, data=body, headers={"User-Agent": "log-witness/1", **(headers or {})}
    )
    try:
        try:
            response = _opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as e:
            response = e
        with response:
            data = response.read(MAX_RESPONSE + 1)
            if len(data) > MAX_RESPONSE:
                return 0, "the answer is larger than %d bytes" % MAX_RESPONSE
            return response.status, data.decode("ascii", "replace")
    except Exception as e:  # urllib lets several kinds through; all mean "no answer"
        return 0, "%s: %s" % (type(e).__name__, e)


def get_tree_head(url, log_key):
    """The log's tree head, or None if there is no usable answer now"""
    status, text = http(url.rstrip("/") + "/get-tree-head")
    if status != 200:
        say("  get-tree-head: status %d, %s" % (status, one_line(text)))
        return None
    try:
        reader = Reader(text)
        tree = TreeHead(reader)
        reader.end()
    except ValueError as e:
        say("  get-tree-head: the answer can't be read: %s" % e)
        return None
    if not tree.signed_by_log(log_key):
        raise Refuse("%s sent a tree head without a valid signature by that log" % url)
    return tree


def fetch_proof(repo, url, log_key, tree, message, public, signature):
    """(proof text, "") or (None, what is missing) for one entry in this tree. A
    log that sends something false ends the run: that is news, not bad luck."""
    leaf_hash = sha256(b"\0" + sha256(message) + signature + sha256(public))
    index, path = 0, []
    if tree.size < 2:
        if tree.root != leaf_hash:
            return None, "our entry is not in the tree head yet"
    else:
        status, text = http(
            "%s/get-inclusion-proof/%d/%s" % (url.rstrip("/"), tree.size, leaf_hash.hex())
        )
        if status != 200:
            return None, "get-inclusion-proof: status %d, %s" % (status, one_line(text))
        try:
            reader = Reader(text)
            index, path = read_inclusion(reader)
            reader.end()
        except ValueError as e:
            return None, "get-inclusion-proof: the answer can't be read: %s" % e
    proof = Proof(sha256(log_key), sha256(public), signature, tree, index, path)
    try:
        proof.verify(message, public, repo.policy)
    except Refuse as e:
        raise Refuse("%s sent a false proof: %s. Nothing was saved" % (url, e)) from None
    return proof.text(), ""


class Submission:
    """One line, signed, ready to send"""

    def __init__(self, repo, line, signing_key, rate_key):
        position, _, _ = strict_line(line)
        if signing_key.public != repo.keys.at(position):
            raise Refuse("the signing key is not the one listed for position %d" % position)
        self.repo, self.rate_key = repo, rate_key
        self.message = sha256(line.encode("ascii"))
        self.public = signing_key.public
        self.signature = signing_key.sign(LEAF_NAMESPACE + sha256(self.message))
        self.body = "message=%s\nsignature=%s\npublic_key=%s\n" % (
            self.message.hex(),
            self.signature.hex(),
            self.public.hex(),
        )

    def send(self, deadline, per_log, pause):
        """The proof's text, from the first of the policy's logs that gives one"""
        problems = []
        for log_key, url in self.repo.policy.logs:
            if url is None:
                continue
            say("  sending to %s" % url)
            try:
                until = min(deadline, time.monotonic() + per_log)
                return self._send_to(log_key, url.rstrip("/"), until, pause)
            except LogUnavailable as e:
                problems.append("%s: %s" % (url, e))
                annotate("warning", "%s: %s" % (url, e))
        raise Refuse(
            "no Sigsum log gave a proof; the line stays under pending/ and the next run "
            "tries again. %s" % ("; ".join(problems) or "The policy file gives no log's address")
        )

    def _send_to(self, log_key, url, until, pause):
        headers = {
            "sigsum-token": make_token(self.repo, self.rate_key, log_key),
            "Content-Type": "text/plain",
        }
        accepted, last = False, "no answer"
        while time.monotonic() < until:
            if not accepted:
                status, text = http(url + "/add-leaf", self.body.encode("ascii"), headers)
                last = "add-leaf: status %d, %s" % (status, one_line(text))
                if status == 200:
                    accepted = True
                    say("  accepted")
                elif status == 429:
                    raise LogUnavailable("it says we sent too many entries today (429)")
                elif 300 <= status < 500:
                    raise LogUnavailable(
                        "it refused the entry (%s). If this is about the token, compare the DNS "
                        "record _sigsum_v1.%s with the rate-limit key" % (last, self.repo.domain)
                    )
            if accepted:
                proof, last = self._collect(log_key, url)
                if proof is not None:
                    return proof
            time.sleep(max(0, min(pause, until - time.monotonic())))
        raise LogUnavailable("not finished in the time allowed (%s)" % last)

    def _collect(self, log_key, url):
        tree = get_tree_head(url, log_key)
        if tree is None:
            return None, "no tree head"
        witnesses = tree.witnessed_by(log_key, self.repo.policy)
        if not self.repo.policy.enough(witnesses):
            return None, "too few valid witness cosignatures: %d" % len(witnesses)
        return fetch_proof(
            self.repo, url, log_key, tree, self.message, self.public, self.signature
        )


def make_token(repo, rate_key, log_key):
    signature = rate_key.sign(TOKEN_NAMESPACE + log_key).hex()
    _private.append(signature)
    return "%s %s" % (repo.domain, signature)


def check_keys(repo, signing_key, rate_key):
    if signing_key.public == rate_key.public:
        raise Refuse("the signing key and the rate-limit key are the same; make two")
    if not repo.keys.lists(signing_key.public):
        swapped = ": the two secrets are swapped" if repo.keys.lists(rate_key.public) else ""
        raise Refuse("the signing key is not listed in keys/signing-keys.pub%s" % swapped)


# --- Lines that can't be signed any more ------------------------------------
#
# After a change of key, a line may be waiting that only the old key could sign.
# Whether it was sent before can be read from the logs, which are public: every
# entry is fetched and hashed, and the result must be the root that the witnesses
# cosigned, so a log can't leave one out. An entry found this way has the old
# key's signature in it, which is all that its proof needs.


def tree_root(hashes):
    """The Merkle root (RFC 9162, 2.1.1) over leaf hashes, one at a time"""
    stack = []  # (number of leaves, root), larger subtrees first
    for node in hashes:
        size = 1
        while stack and stack[-1][0] == size:
            node = sha256(b"\1" + stack.pop()[1] + node)
            size *= 2
        stack.append((size, node))
    root = stack.pop()[1] if stack else sha256(b"")
    while stack:
        root = sha256(b"\1" + stack.pop()[1] + root)
    return root


def search_log(repo, url, log_key, wanted, deadline):
    """The entries made by listed keys whose checksum is in `wanted`, as
    (checksum, public key, signature), and the tree head. LogUnavailable if the
    log can't be read whole."""
    url = url.rstrip("/")
    tree = get_tree_head(url, log_key)
    if tree is None:
        raise LogUnavailable("no tree head")
    # An older tree head is just as genuine, but lacks the entries since
    oldest = time.time() - FRESH_SECONDS
    witnesses = tree.witnessed_by(log_key, repo.policy)
    if not repo.policy.enough([name for name, when in witnesses.items() if when >= oldest]):
        raise LogUnavailable("no tree head with enough cosignatures from the last hour")
    ours = {sha256(public): public for _, public in repo.keys.keys}
    hashes, found = [], []
    while len(hashes) < tree.size:
        if time.monotonic() > deadline:
            raise LogUnavailable("not read whole in the time allowed")
        end = min(len(hashes) + PAGE, tree.size)
        status, text = http("%s/get-leaves/%d/%d" % (url, len(hashes), end))
        entries = re.findall(
            r"^leaf=([0-9a-fA-F]{64}) ([0-9a-fA-F]{128}) ([0-9a-fA-F]{64})$", text, re.MULTILINE
        )
        if status != 200 or not entries:
            raise LogUnavailable("get-leaves: status %d, %s" % (status, one_line(text)))
        for entry in entries:
            checksum, signature, key_hash = (bytes.fromhex(part) for part in entry)
            hashes.append(sha256(b"\0" + checksum + signature + key_hash))
            if checksum in wanted and key_hash in ours:
                found.append((checksum, ours[key_hash], signature))
    if tree_root(hashes) != tree.root:
        raise LogUnavailable("the entries it sent are not all of the log's")
    return found, tree


def settle_unsignable(repo, lines, deadline):
    """For each waiting line that our key can't sign: save its proof if it was
    entered before, or say what to do. Returns the sentences for the owner."""
    wanted = {}  # checksum -> the dates that wait with that line; days can share one
    for date, line in lines.items():
        wanted.setdefault(sha256(sha256(line.encode("ascii"))), []).append(date)
    misfits, unread = set(), []
    for log_key, url in repo.policy.logs:
        if url is None:
            unread.append("a log without an address in sigsum.policy")
            continue
        if not wanted:
            break
        say("Looking through %s for lines that can't be signed any more" % url)
        try:
            found, tree = search_log(repo, url, log_key, wanted, deadline)
            for checksum, public, signature in found:
                if checksum not in wanted:
                    continue
                line = lines[wanted[checksum][0]]
                if public != repo.keys.at(strict_line(line)[0]):
                    misfits.add(checksum)
                    continue
                message = sha256(line.encode("ascii"))
                text, missing = fetch_proof(repo, url, log_key, tree, message, public, signature)
                if text is None:
                    raise LogUnavailable(missing)
                for date in wanted.pop(checksum):
                    repo.save(date, line, text)
                    name = repo.saved_name(date, "proof")
                    say("It was entered before. Its proof verifies: %s" % name)
        except LogUnavailable as e:
            unread.append("%s: %s" % (url, e))
            annotate("warning", unread[-1])
    problems = []
    for date, checksum in sorted((d, c) for c, dates in wanted.items() for d in dates):
        name = repo.pending_name(date)
        if checksum in misfits:
            problems.append(
                "%s was entered, but by another key than keys/signing-keys.pub lists for its "
                "position: correct the valid-from there" % name
            )
        elif unread:
            problems.append(
                "%s can't be signed with this key, and whether it was entered before could not "
                "be found out: don't delete it, the next run looks again (%s)"
                % (name, "; ".join(unread))
            )
        elif date >= today():
            problems.append(
                "%s can't be signed with this key and is not in Sigsum's logs; as it is from "
                "today, don't delete it before tomorrow's run says so again" % name
            )
        else:
            problems.append(
                "%s can't be signed with this key and was never entered in any of the policy's "
                "logs (all of their entries were checked): delete that file" % name
            )
    return problems


# --- The commands -----------------------------------------------------------


def today():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def held_lines(repo):
    """What the governance log must still hold: the last line with a proof
    (which must verify), and every pending one"""
    held, pending = [], repo.pending()
    finished = [date for date in repo.saved() if date not in pending]
    if finished:
        held.append(repo.verify_saved(finished[-1])[0])
    for date in pending:
        line = repo.read(repo.pending_name(date))
        strict_line(line)
        held.append(line)
    return held


def show_line(line):
    say("Line:     %s" % line.rstrip("\n"))
    say("SHA-256:  %s (the message Sigsum is given)" % sha256(line.encode("ascii")).hex())


def first_entry_waits(repo, args):
    """True, after saying so, if this run may not make the first entry. A line
    left waiting by a first run that stopped half-way counts as no entry: it may
    have been refused, and then this run would make the first one."""
    if repo.saved() or args.started_by in ("hand", "workflow_dispatch"):
        return False
    if repo.pending():
        annotate(
            "warning",
            "the first real run did not finish: %s has no proof yet. Start the workflow by hand "
            "with Dry run unticked. This scheduled run did nothing"
            % ", ".join(repo.pending_name(date) for date in repo.pending()),
        )
    else:
        annotate(
            "notice",
            "nothing is published yet, and the first real run has to be started by hand "
            "(SETUP.md, step 9). This scheduled run did nothing",
        )
    return True


KEY_REPLACED = (
    "the secret SIGNING_KEY still holds a key that keys/signing-keys.pub says is replaced: store "
    "the new key in it"
)


def key_waits(first):
    return (
        "the newest signing key is listed from position %d, which the governance log has not "
        "reached; lines go on when it has" % first
    )


def prepare(repo, args):
    if first_entry_waits(repo, args):
        return
    date = today()
    held = held_lines(repo)
    line = governance_head(repo, held)
    say("The governance log verifies and still holds the %d line(s) it is held to." % len(held))
    position = strict_line(line)[0]
    repo.keys.at(position)
    waits = repo.keys.waits(position)
    if repo.exists(repo.pending_name(date)):
        say("Today's line is already written and waits for its proof.")
    elif repo.exists(repo.saved_name(date, "proof")):
        repo.verify_saved(date)
        say("Today's line already has its proof; nothing new to submit.")
    elif waits:
        annotate("notice", key_waits(waits))
    else:
        repo.write(repo.pending_name(date), line)
        show_line(line)
        say("Written to %s" % repo.pending_name(date))


def submit(repo, args):
    if first_entry_waits(repo, args):
        return
    if not repo.pending():
        say("No line is waiting to be submitted.")
        return
    if not args.signing_key or not args.rate_limit_key:
        raise Refuse("submit needs --signing-key and --rate-limit-key")
    signing_key = read_private_key(args.signing_key, "signing key")
    rate_key = read_private_key(args.rate_limit_key, "rate-limit key")
    check_keys(repo, signing_key, rate_key)
    deadline = time.monotonic() + args.minutes * 60
    unsignable, problems = {}, []
    for date in repo.pending():
        line = repo.read(repo.pending_name(date))
        say("%s:" % date)
        show_line(line)
        position = strict_line(line)[0]
        if repo.keys.replaced(signing_key.public, position):
            say("  this one is for the new key to sign")
            if not problems:
                problems.append(KEY_REPLACED)
            continue
        if repo.keys.at(position) != signing_key.public:
            say("  only another key can sign this one; looked into after the others")
            unsignable[date] = line
            continue
        text = Submission(repo, line, signing_key, rate_key).send(
            deadline, per_log=args.minutes * 60 / 2, pause=args.pause
        )
        repo.save(date, line, text)
        say("The proof verifies. Saved as %s" % repo.saved_name(date, "proof"))
    if unsignable:
        problems += settle_unsignable(repo, unsignable, deadline)
    if problems:
        raise Refuse("; ".join(problems))


def dry_run(repo, args):
    line = governance_head(repo, held_lines(repo))
    say("The governance log verifies and holds what we published before.")
    show_line(line)
    if bool(args.signing_key) != bool(args.rate_limit_key):
        raise Refuse("give both keys or neither")
    if args.signing_key:
        rate_key = read_private_key(args.rate_limit_key, "rate-limit key")
        signing_key = read_private_key(args.signing_key, "signing key")
        position = strict_line(line)[0]
        repo.keys.at(position)
        check_keys(repo, signing_key, rate_key)
        first = repo.keys.waits(position)
        if first:
            if signing_key.public != repo.keys.at(first):
                raise Refuse("the signing key is listed, but it is not the newest one")
            annotate("notice", key_waits(first))
        elif repo.keys.replaced(signing_key.public, position):
            raise Refuse(KEY_REPLACED)
        else:
            Submission(repo, line, signing_key, rate_key)
        for log_key, _ in repo.policy.logs:
            make_token(repo, rate_key, log_key)
        say("Both keys can be read, and the signing key is the listed one.")
        say("DNS:      _sigsum_v1.%s must be a TXT record with exactly" % repo.domain)
        say("          %s" % rate_key.public.hex())
    else:
        annotate("warning", "no keys were given, so they were not checked")
    good = 0
    for log_key, url in repo.policy.logs:
        if url is None:
            continue
        tree = get_tree_head(url, log_key)
        if tree is None:
            annotate("warning", "%s gives no tree head now" % url)
            continue
        witnesses = tree.witnessed_by(log_key, repo.policy)
        enough = repo.policy.enough(witnesses)
        good += enough
        say(
            "Log:      %s has %d entries, cosigned by %d witness(es) of the policy: %s"
            % (url, tree.size, len(witnesses), "enough" if enough else "NOT ENOUGH")
        )
    if not good:
        raise Refuse("no Sigsum log in the policy file is usable now")
    say("Dry run: nothing was submitted and no file was changed.")


def verify(repo, args):
    if len(args.files) not in (0, 2):
        raise Refuse("give a line file and its proof file, or nothing to check all that are saved")
    if args.files:
        line, text = (repo.read(os.path.abspath(name)) for name in args.files)
        position, entry_id, _ = strict_line(line)
        proof = parse_proof(text)
        witnesses = proof.verify(sha256(line.encode()), repo.keys.at(position), repo.policy)
        results = [(args.files[1], position, entry_id, witnesses)]
    else:
        results = []
        previous = 0
        for date in repo.saved():
            line, position, witnesses = repo.verify_saved(date)
            if position < previous:
                raise Refuse("%s names an earlier position than the day before it" % date)
            previous = position
            results.append((date, position, strict_line(line)[1], witnesses))
        if not results:
            say("No proof is saved yet.")
    for name, position, entry_id, witnesses in results:
        times = ", ".join(
            "%s %s" % (
                witness,
                datetime.datetime.fromtimestamp(when, datetime.timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S UTC"
                ),
            )
            for witness, when in sorted(witnesses.items())
        )
        say("ok  %s  position %d, %s  (%s)" % (name, position, entry_id, times))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = {"prepare": prepare, "submit": submit, "dry-run": dry_run, "verify": verify}
    parser.add_argument("command", choices=commands)
    parser.add_argument("files", nargs="*", help="verify: a line file and its proof file")
    parser.add_argument("--signing-key", metavar="FILE")
    parser.add_argument("--rate-limit-key", metavar="FILE")
    parser.add_argument("--minutes", type=float, default=12, help="submit: give up after this")
    parser.add_argument(
        "--started-by",
        default="hand",
        metavar="EVENT",
        help="GitHub's name for what started this; only by hand is the first entry made",
    )
    parser.add_argument("--pause", type=float, default=5, help="submit: seconds between tries")
    argv = list(sys.argv[1:] if argv is None else argv)
    argv = ["dry-run" if word == "--dry-run" else word for word in argv]
    args = parser.parse_args(argv)
    if args.files and args.command != "verify":
        parser.error("only verify takes files")
    try:
        commands[args.command](Repo(), args)
        return 0
    except Refuse as e:
        annotate("error", str(e))
    except Exception as e:
        print(clean(traceback.format_exc(), 20000), flush=True)
        annotate("error", "unexpected %s; see the lines above" % type(e).__name__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
