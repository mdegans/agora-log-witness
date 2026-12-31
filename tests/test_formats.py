"""The formats and the arithmetic, against published vectors.

Sigsum's are from sigsum-go (pkg/proof/proof_test.go, pkg/types/*_test.go,
pkg/crypto/ed25519_test.go; BSD 2-Clause, see LICENSE-sigsum), the line's from
agora-agentkit (vectors/govlog_head/head_line.json).
"""

import importlib.util
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import unittest

from standin import govlog, merkle_path, merkle_root, private_file, public_line, sha256, w

HERE = os.path.dirname(os.path.abspath(__file__))

MESSAGE = b" " * 26 + b"foo-4\n"
LOG = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKwmwKhVrEUaZTlHjhoWA4jwJLOF8TY+/NpHAXAHbAHl"
SUBMITTER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMdLcxVjCAQUHbD4jCfFP+f8v1nmyjWkq6rXiexrK8II"
WITNESS = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMvjV+a0ZASecDt75siSARk6zCoYwJWwaRqvULmx4VeK"
PROOF = """version=2
log=7c5fafc796c201e0fcd7567c5033a2777ec28363f54ea0ba97b57bece0d96acd
leaf=8a578b9649ba01b7d29dd557906975d68a3aec50e3f9c08690420b8c6426856d 79b489a38548a67d78f06221b014d41be58b703237d17b4f203f0dd4ead9e2597149c2f118894581ce7473a61fa880716af6ff2138bade2cecc4b297099bf104

size=4
root_hash=3ddc56fd46e71e517b6936b977a457da7d398108141fcdf5c8386cdd724ab7a8
signature=ccbdd8c784726b732b8edd2039fbad5506e4acccd56e3e5d86c0ee109b3d2662e6881fe3d09fc48f9ddd31494463c5ec44926ff9158785ad1dd9b5d6434b0804
cosignature=bd8385aa82e07c3e1e297a1600c12bb25ce7a9490b5c1287ec30e09ac4c8b884 1683202758 e8d6c447d7847d5c1431ef86f8c60fa0cbacd975388b2a8f202fe4b0f9d0d544989c9d9351752d86aae2df72b9d7135b6b09de2ccaa6d68edf638105d69be609

leaf_index=3
node_hash=61010ae798308f5b97237615ab8c1b14f2c782c37616e97d0a170b617bc7a4ce
node_hash=a5c3752be610d605ce5c64ee2e28ee5b94a1cc0a68742f18f24c9b5c82d07298
"""
SIZE_1 = """version=2
log=24a68b92fe18d8fb6dce4b3a3c8ac25453eb4ee6c3bb575651bdfbda95e2e952
leaf=518ac523804cb74e2cb41f219aed1bfccc76a1202d8b891eed1a7cf3791eab9c 90c47772e2758fac56740ad52913af66874dc49b31ef21e4fab544a2836b7d9991f07559792f22c617c172e10391317b4a0a4396c4eb9cfc1871ed07a360240f

size=1
root_hash=b02bd71073448d7a3ee402892f96c9d78b712242deed7e6fd8a98abcde33f46d
signature=2eb4bfb59aa08531f325b8b233859d5c62187a311c7bb32e4cbd61e3a2b458d4e4451cfeb8a920d3cb4f755ed2f5f895628c0d92463f6f2d7d12fdf56f070d04
"""


def raw(line):
    return w.KeyList(line + " valid-from=1").at(1)


POLICY = "log %s\nwitness a %s\nquorum a\n" % (raw(LOG).hex(), raw(WITNESS).hex())


class SigsumVectors(unittest.TestCase):
    def test_their_proof_verifies_here(self):
        found = w.Proof.parse(PROOF).verify(MESSAGE, raw(SUBMITTER), w.Policy(POLICY))
        self.assertEqual(found, {"a": 1683202758})

    def test_proofs_are_written_as_theirs(self):
        for text in (PROOF, SIZE_1):
            self.assertEqual(w.Proof.parse(text).text(), text)

    def test_every_changed_digit_is_caught(self):
        policy = w.Policy(POLICY)
        for number, line in enumerate(PROOF.splitlines()):
            for at in {len(line) - 1, line.find("=") + 1, line.rfind(" ") + 1}:
                if not line or at == 0:
                    continue
                digit = "1" if line[at] == "0" else "0"
                lines = PROOF.splitlines()
                lines[number] = line[:at] + digit + line[at + 1 :]
                with self.assertRaises((ValueError, w.Refuse), msg=lines[number]):
                    w.Proof.parse("\n".join(lines) + "\n").verify(MESSAGE, raw(SUBMITTER), policy)

    def test_the_wrong_message_key_or_policy_is_caught(self):
        proof, policy = w.Proof.parse(PROOF), w.Policy(POLICY)
        for message, key, by in [
            (MESSAGE[:-1] + b" ", raw(SUBMITTER), policy),
            (MESSAGE, raw(WITNESS), policy),
            (MESSAGE, raw(SUBMITTER), w.Policy(POLICY.replace(raw(LOG).hex(), "11" * 32))),
            (MESSAGE, raw(SUBMITTER), w.Policy(POLICY.replace(raw(WITNESS).hex(), "11" * 32))),
        ]:
            with self.assertRaises(w.Refuse):
                proof.verify(message, key, by)

    def test_malformed_proofs_are_refused(self):
        for text in [
            "",
            PROOF[:-1],
            PROOF + "\n",
            PROOF.replace("version=2", "version=1"),
            PROOF.replace("\n\n", "\n"),
            PROOF.replace("size=4", "size=04"),
            PROOF.replace("size=4", "size=9223372036854775808"),
            PROOF.replace("\n", "\r\n"),
            SIZE_1 + "\nleaf_index=0\n",
            SIZE_1.replace("size=1", "size=2"),
        ]:
            with self.assertRaises(ValueError, msg=text):
                w.Proof.parse(text)

    def test_signing(self):
        key = w.SigningKey(
            bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        )
        self.assertEqual(
            key.public.hex(), "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        )
        self.assertEqual(
            key.sign(b"\x72").hex(),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        self.assertNotIn("4ccd", repr(key))

    def test_sizes_of_what_is_signed(self):
        """log.md: 56 octets for a leaf, 59 for a token"""
        self.assertEqual(len(w.LEAF_NAMESPACE + bytes(32)), 56)
        self.assertEqual(len(w.TOKEN_NAMESPACE + bytes(32)), 59)


class Merkle(unittest.TestCase):
    def test_paths(self):
        """Every entry of every tree up to 33, and none at another place"""
        leaves = [sha256(b"\0%d" % i) for i in range(33)]
        for size in range(1, 34):
            root = merkle_root(leaves[:size])
            self.assertEqual(w.tree_root(leaves[:size]), root)
            for index in range(size):
                path = merkle_path(index, leaves[:size])
                self.assertEqual(w.root_from_path(leaves[index], index, size, path), root)
                self.assertNotEqual(w.root_from_path(leaves[index], index + 1, size, path), root)
                self.assertIsNone(w.root_from_path(leaves[index], index, size, path + [root]))
                if path:
                    self.assertNotEqual(
                        w.root_from_path(leaves[index], index, size, path[:-1]), root
                    )


class OnlyOurFilesRun(unittest.TestCase):
    def test_planted_modules(self):
        """As the workflow runs it, neither a file named like a standard module
        nor a compiled verifier in __pycache__ is used"""
        with tempfile.TemporaryDirectory() as root:
            for name in ("witness.py", "verify_governance_log.py", "config.json", "sigsum.policy"):
                shutil.copy(os.path.join(os.path.dirname(HERE), name), root)
            os.mkdir(os.path.join(root, "keys"))
            for name in ("keys/signing-keys.pub", "json.py", "signal.py", "evil.py"):
                with open(os.path.join(root, name), "w", encoding="ascii") as handle:
                    handle.write("" if name.startswith("keys") else "raise SystemExit('planted')")
            py_compile.compile(
                os.path.join(root, "evil.py"),
                importlib.util.cache_from_source(os.path.join(root, "verify_governance_log.py")),
                invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
            )

            def run(*flags):
                command = [sys.executable, *flags, "witness.py", "verify"]
                return subprocess.run(command, cwd=root, capture_output=True, text=True)

            self.assertIn("planted", run("-B").stderr)  # so the plant works
            result = run("-I", "-B")
            self.assertEqual((result.returncode, result.stdout), (0, "No proof is saved yet.\n"))

    def test_the_workflow_runs_it_so(self):
        path = os.path.join(os.path.dirname(HERE), ".github", "workflows", "witness.yml")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertEqual(text.count("witness.py "), text.count("python3 -I -B witness.py "))
        self.assertGreater(text.count("python3 -I -B witness.py "), 2)


class Printing(unittest.TestCase):
    def test_runner_commands_are_broken(self):
        text = "a ##[error]b\n::error::c\r  ::d::\x85##\0[e]\u2028::f"
        out = w.clean(text) + "\n" + w.one_line(text)
        self.assertNotIn("##[", out)
        for line in out.splitlines():
            self.assertFalse(line.strip().startswith("::"), line)


class TheLine(unittest.TestCase):
    def test_vectors(self):
        with open(os.path.join(HERE, "vectors", "head_line.json"), encoding="utf-8") as handle:
            vector = json.load(handle)
        for case in vector["lines"]:
            self.assertEqual(sha256(case["line"].encode()).hex(), case["sha256"])
            self.assertEqual(w.strict_line(case["line"])[0], case["head"]["chain_seq"])
            with self.assertRaises(w.Refuse):  # the line feed is part of what is hashed
                w.strict_line(case["line"][:-1])
        for text in vector["refused"]:
            with self.assertRaises(w.Refuse, msg=repr(text)):
                w.strict_line(text)
        for case in vector["checks"]:
            verdict, number, _ = govlog.check_head(vector["chains"][case["chain"]], case["line"])
            self.assertEqual((verdict, number), (case["verdict"], case["number"]))


class Keys(unittest.TestCase):
    def test_our_own_writer(self):
        self.assertEqual(
            w.parse_private_key(private_file(b"s" * 32), "key").public,
            w.SigningKey(b"s" * 32).public,
        )

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is not installed")
    def test_files_ssh_keygen_writes(self):
        with tempfile.TemporaryDirectory() as scratch:

            def make(*arguments):
                path = os.path.join(scratch, "k%d" % len(os.listdir(scratch)))
                command = ["ssh-keygen", "-q", "-f", path, "-C", "test"] + list(arguments)
                subprocess.run(command, check=True, stdin=subprocess.DEVNULL)
                with open(path, encoding="ascii") as handle:
                    private = handle.read()
                with open(path + ".pub", encoding="ascii") as handle:
                    return private, handle.read()

            for _ in range(5):
                private, public = make("-t", "ed25519", "-N", "")
                listed = w.KeyList(" ".join(public.split()[:2]) + " valid-from=1")
                for pasted in (private, private.strip(), private.replace("\n", "\r\n") + "\n\n"):
                    self.assertEqual(w.parse_private_key(pasted, "key").public, listed.at(1))
            for arguments, reason in [
                (("-t", "ed25519", "-N", "a phrase"), "passphrase"),
                (("-t", "ecdsa", "-N", ""), "not an Ed25519"),
            ]:
                private, _ = make(*arguments)
                with self.assertRaisesRegex(w.Refuse, reason):
                    w.parse_private_key(private, "key")
            with self.assertRaisesRegex(w.Refuse, "whole OpenSSH"):
                w.parse_private_key(public, "key")

    def test_damaged_files(self):
        good = private_file(b"s" * 32)
        lines = good.splitlines()
        for text in ["", "\n", good[:-20], "\n".join(lines[:2] + lines[3:]), good.replace("A", "B")]:
            with self.assertRaises(w.Refuse) as caught:
                w.parse_private_key(text, "key")
            self.assertNotIn(lines[2], str(caught.exception))

    def test_the_list(self):
        old, new = w.SigningKey(b"a" * 32), w.SigningKey(b"b" * 32)
        first, second = public_line(old, "valid-from=1"), public_line(new, "valid-from=100")
        keys = w.KeyList("# note\n\n" + first + second)
        self.assertEqual([keys.at(n) for n in (1, 99)], [old.public] * 2)
        self.assertEqual([keys.at(n) for n in (100, 5000)], [new.public] * 2)
        for text in [
            second,
            second + first,
            first + public_line(new, "valid-from=1"),
            first + public_line(old, "valid-from=9"),
            public_line(old, "me@example.org"),
            "ssh-ed25519 AAAA valid-from=1\n",
        ]:
            with self.assertRaises(w.Refuse, msg=text):
                w.KeyList(text)
        with self.assertRaisesRegex(w.Refuse, "no signing key yet"):
            w.KeyList("# nothing\n").at(1)


class Policies(unittest.TestCase):
    def test_the_one_in_this_repository(self):
        with open(os.path.join(os.path.dirname(HERE), "sigsum.policy"), encoding="ascii") as f:
            policy = w.Policy(f.read())
        self.assertEqual((len(policy.logs), len(policy.witnesses)), (2, 3))
        names = [name for name, _ in policy.witnesses.values()]
        self.assertFalse(policy.enough(names[:1]))
        self.assertTrue(policy.enough(names[1:]))

    def test_nested_groups(self):
        """The example of doc/policy.md"""
        text = "log %s\n" % ("0" * 64)
        for i, name in enumerate(["X1", "X2", "X3", "Y1", "Y2", "Y3"], 1):
            text += "witness %s %064x\n" % (name, i)
        text += "group X-witnesses 2 X1 X2 X3\ngroup Y-witnesses any Y1 Y2 Y3\n"
        text += "group X-and-Y all X-witnesses Y-witnesses\nquorum X-and-Y\n"
        policy = w.Policy(text)
        self.assertTrue(policy.enough(["X1", "X3", "Y2"]))
        self.assertFalse(policy.enough(["X1", "X2", "X3"]))
        self.assertFalse(policy.enough(["X1", "Y1", "Y2", "Y3"]))

    def test_refused(self):
        log, witness = "log %s\n" % ("0" * 64), "witness a %s\n" % ("1" * 64)
        for text in [
            "",
            log + witness,
            witness + "quorum a\n",
            log + "quorum none\n",
            log + "quorum a\n",
            log + log + witness + "quorum a\n",
            log + witness + witness + "quorum a\n",
            log + witness + "quorum a\nquorum a\n",
            log + witness + "group g 2 a\nquorum g\n",
            log + witness + "group g 1 a a\nquorum g\n",
            log + witness + "group g 1 a\ngroup h 1 a\nquorum g\n",
            log + "witness a sigsum+key\nquorum a\n",
            log + witness + "quorum a\nsomething else\n",
        ]:
            with self.assertRaises(w.Refuse, msg=text):
                w.Policy(text)


if __name__ == "__main__":
    unittest.main()
