"""The whole job against the stand-in: honest, slow, refusing and lying logs, a
governance log that was changed, and runs that stop half-way."""

import contextlib
import io
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

import standin
from standin import w


class Flow(unittest.TestCase):
    logs = 1

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.world = standin.Standin(self.logs)
        self.addCleanup(self.world.close)
        self.keys = []
        for name, text in zip(("signing", "rate"), self.world.write_repo(self.root)):
            self.keys.append(os.path.join(self.root, name))
            with open(self.keys[-1], "w", encoding="ascii") as handle:
                handle.write(text)
        self.log = self.world.logs[0]
        genesis = [self.world.governance_key.public.hex()]
        for patch in (
            mock.patch.object(w.govlog, "PUBLISHED_KEYS", genesis),
            mock.patch.object(w, "ROOT", self.root),
            mock.patch.object(w.Repo.__init__, "__defaults__", (self.root,)),
            mock.patch.object(w._governance_head, "__defaults__", (2, 0)),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.day("2026-01-01")

    def day(self, date):
        patch = mock.patch.object(w, "today", lambda: date)
        patch.start()
        self.addCleanup(patch.stop)

    def run_command(self, command, *files, seconds=20.0, keys=True, by="workflow_dispatch"):
        arguments = [command, *files, "--minutes", str(seconds / 60), "--pause", "0.01"]
        arguments += ["--started-by", by]
        if keys and command != "verify":
            arguments += ["--signing-key", self.keys[0], "--rate-limit-key", self.keys[1]]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = w.main(arguments)
        return code, out.getvalue()

    def ok(self, *arguments, **options):
        code, out = self.run_command(*arguments, **options)
        self.assertEqual(code, 0, out)
        return out

    def fails(self, sentence, *arguments, **options):
        """Red, with a sentence on the last line, and every saved proof good"""
        code, out = self.run_command(*arguments, **options)
        self.assertEqual(code, 1, out)
        self.assertIn(sentence, out.splitlines()[-1])
        self.assertTrue(out.splitlines()[-1].startswith("ERROR: "), out)
        self.all_saved_verify()
        return out

    def all_saved_verify(self):
        for name in self.files("lines"):
            if name.endswith(".proof"):
                self.ok("verify", os.path.join(self.root, name[:-5] + "line"),
                        os.path.join(self.root, name))

    def files(self, folder):
        top = os.path.join(self.root, folder)
        return sorted(
            os.path.relpath(os.path.join(at, name), self.root)
            for at, _, names in os.walk(top)
            for name in names
        )

    def full_day(self, date):
        self.day(date)
        self.ok("prepare")
        self.ok("submit")

    def new_key(self, valid_from):
        seed = os.urandom(32)
        with open(os.path.join(self.root, "keys/signing-keys.pub"), "a", encoding="ascii") as f:
            f.write(standin.public_line(w.SigningKey(seed), "valid-from=%d" % valid_from))
        with open(self.keys[0], "w", encoding="ascii") as handle:
            handle.write(standin.private_file(seed))

    SAVED = ["lines/2026/2026-01-01.line", "lines/2026/2026-01-01.proof"]
    PENDING = ["pending/2026-01-01.line"]


class Honest(Flow):
    def test_accepted_at_once(self):
        self.ok("prepare")
        self.assertEqual((self.files("pending"), self.files("lines")), (self.PENDING, []))
        self.ok("submit")
        self.assertEqual((self.files("pending"), self.files("lines")), ([], self.SAVED))
        self.assertIn("ok  2026-01-01  position 4, GOV-2026-0004", self.ok("verify"))
        with open(os.path.join(self.root, self.SAVED[0]), "rb") as handle:
            self.assertEqual(self.log.messages, [standin.sha256(handle.read())])

    def test_accepted_after_202(self):
        self.log.before_accepting = 3
        self.ok("prepare")
        self.ok("submit")
        self.assertEqual(self.log.requests.count("add-leaf"), 4)
        self.ok("verify")

    def test_the_first_entry_of_a_log(self):
        self.log.leaves = []
        self.full_day("2026-01-01")
        self.ok("verify")

    def test_a_second_run_the_same_day(self):
        self.full_day("2026-01-01")
        size = len(self.log.leaves)
        self.world.chain = standin.make_chain(self.world.governance_key, 6)
        self.assertIn("already has its proof", self.ok("prepare"))
        self.assertIn("No line is waiting", self.ok("submit"))
        self.assertEqual((len(self.log.leaves), self.files("lines")), (size, self.SAVED))

    def test_missed_days_and_a_day_without_a_new_entry(self):
        self.full_day("2026-01-01")
        size = len(self.log.leaves)
        self.full_day("2026-01-02")  # the same line: the same entry, not a second
        self.assertEqual(len(self.log.leaves), size)
        self.world.chain = standin.make_chain(self.world.governance_key, 9)
        self.full_day("2026-01-05")
        self.assertEqual(len(self.log.leaves), size + 1)
        self.assertEqual(self.ok("verify").count("ok  "), 3)

    def test_dry_run_submits_and_writes_nothing(self):
        before = self.files(".")
        out = self.ok("--dry-run")
        self.assertIn(self.world.rate.public.hex(), out)
        self.assertEqual(self.files("."), before)
        self.assertEqual(set(self.log.requests), {"get-tree-head"})
        self.assertIn("they were not checked", self.ok("dry-run", keys=False))
        self.log.fault = "one cosignature"
        self.fails("no Sigsum log in the policy file is usable now", "dry-run")

    def test_a_new_owner_takes_over(self):
        self.full_day("2026-01-01")
        self.new_key(5)
        self.assertIn("NOTICE: the newest signing key is listed from position 5", self.ok("dry-run"))
        self.day("2026-01-02")
        self.assertIn("NOTICE: the newest signing key", self.ok("prepare"))
        self.assertEqual(self.files("pending"), [])  # nothing that nobody could sign
        self.ok("submit")
        self.world.chain = standin.make_chain(self.world.governance_key, 5)
        self.full_day("2026-01-02")
        self.assertEqual(self.ok("verify").count("ok  "), 2)


class Keys(Flow):
    def test_a_slip_in_valid_from(self):
        self.full_day("2026-01-01")
        self.new_key(50)  # meant 5; the log is at 4
        for command in ("dry-run", "prepare"):
            self.fails("from position 50, but the governance log is only at 4", command)
        self.day("2026-01-02")
        self.fails("from position 50, but the governance log is only at 4", "prepare")
        self.assertEqual(self.files("pending"), [])

    def test_swapped_wrong_or_missing(self):
        self.ok("prepare")
        self.keys.reverse()
        self.fails("the two secrets are swapped", "submit")
        self.keys = [self.keys[0]] * 2
        self.fails("the signing key and the rate-limit key are the same", "submit")
        self.fails("submit needs --signing-key", "submit", keys=False)
        with open(self.keys[0], "w", encoding="ascii") as handle:
            handle.write("\n")  # what an unset secret gives
        self.fails("is the secret set in the environment?", "submit")
        self.assertEqual(self.log.requests, [])
        self.assertEqual(self.files("pending"), self.PENDING)

    def test_no_key_listed(self):
        with open(os.path.join(self.root, "keys/signing-keys.pub"), "w", encoding="ascii"):
            pass
        self.fails("lists no signing key yet", "prepare")
        self.assertEqual(self.files("pending"), [])

    def test_the_dns_record_is_wrong(self):
        self.log.rate_public = bytes(32)
        self.ok("prepare")
        self.fails("compare the DNS record _sigsum_v1.example.org", "submit")


class FirstEntry(Flow):
    """A schedule never makes the first entry; a run by hand does"""

    def scheduled(self):
        for command in ("prepare", "submit"):
            yield self.ok(command, by="schedule", keys=False)  # not even the keys are read

    def test_scheduled_with_nothing_saved(self):
        for by in ("schedule", "push", ""):
            self.assertIn("has to be started by hand", self.ok("prepare", by=by))
        for out in self.scheduled():
            self.assertTrue(out.startswith("NOTICE: nothing is published yet"), out)
        self.assertEqual((self.files("pending"), self.files("lines")), ([], []))
        self.assertEqual(self.log.requests, [])
        self.full_day("2026-01-01")  # by hand
        self.assertEqual(self.files("lines"), self.SAVED)

    def test_scheduled_after_a_first_run_that_stopped(self):
        self.ok("prepare")
        self.log.fault = 429
        self.fails("429", "submit")
        self.log.fault = None
        self.log.requests.clear()
        for out in self.scheduled():
            self.assertTrue(out.startswith("WARNING: the first real run did not finish"), out)
        self.assertEqual((self.files("pending"), self.files("lines")), (self.PENDING, []))
        self.assertEqual(self.log.requests, [])
        self.ok("submit")
        self.assertEqual((self.files("pending"), self.files("lines")), ([], self.SAVED))

    def test_scheduled_after_the_first_entry(self):
        self.full_day("2026-01-01")
        self.day("2026-01-02")
        self.ok("prepare", by="schedule")
        self.ok("submit", by="schedule")
        self.assertEqual(self.ok("verify").count("ok  "), 2)

    def test_a_new_scheduled_run_finishes_a_later_one(self):
        self.full_day("2026-01-01")
        self.day("2026-01-02")
        self.ok("prepare")
        self.ok("submit", by="schedule")
        self.assertEqual(self.files("pending"), [])


class LinesOnlyTheOldKeyCouldSign(Flow):
    logs = 2

    def setUp(self):
        super().setUp()
        self.full_day("2026-01-01")
        self.world.chain = standin.make_chain(self.world.governance_key, 6)
        self.day("2026-01-02")
        self.ok("prepare")  # position 6

    def next_day(self):
        self.new_key(7)
        self.world.chain = standin.make_chain(self.world.governance_key, 8)
        self.day("2026-01-03")
        self.ok("prepare")

    def left(self):
        return self.files("pending"), [n for n in self.files("lines") if n.endswith(".proof")]

    THIRD = "lines/2026/2026-01-03.proof"

    def test_never_entered(self):
        self.next_day()
        self.fails("2026-01-02.line can't be signed with this key and was never entered", "submit")
        self.assertEqual(self.left(), (["pending/2026-01-02.line"], [self.SAVED[1], self.THIRD]))
        os.unlink(os.path.join(self.root, "pending/2026-01-02.line"))  # as it says
        self.ok("submit")
        self.ok("verify")

    def test_entered_before(self):
        for only_second in (False, True):
            with self.subTest(only_second=only_second):
                self.setUp()
                if only_second:
                    self.world.logs[0].fault = 429
                with mock.patch.object(w.Submission, "_collect", side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        self.run_command("submit")
                self.world.logs[0].fault = None
                self.next_day()
                self.assertIn("It was entered before", self.ok("submit"))
                self.assertEqual(len(self.left()[1]), 3)
                self.assertEqual(self.left()[0], [])
                self.ok("verify")

    def test_no_answer_is_not_a_no(self):
        for fault in ("hides ours", "one cosignature"):
            with self.subTest(fault=fault):
                self.setUp()
                self.next_day()
                if fault == "hides ours":
                    self.log.fault = fault
                else:
                    self.world.logs[1].fault = fault
                self.fails("could not be found out: don't delete it", "submit")
                self.assertIn(self.THIRD, self.left()[1])

    def entered_by_the_old_key(self):
        with mock.patch.object(w.Submission, "_collect", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_command("submit")

    def test_an_old_tree_head_is_not_a_no(self):
        self.entered_by_the_old_key()
        self.new_key(7)
        self.day("2026-01-03")
        self.log.fault = "old tree head"
        self.fails("could not be found out: don't delete it", "submit")
        self.assertEqual(self.left()[0], ["pending/2026-01-02.line"])
        self.log.fault = None
        self.ok("submit")
        self.assertEqual(self.left()[0], [])

    def test_two_days_with_the_same_line(self):
        self.day("2026-01-03")
        self.ok("prepare")  # position 6 again
        self.new_key(7)
        self.day("2026-01-05")
        out = self.fails("was never entered", "submit")
        for date in ("2026-01-02", "2026-01-03"):
            self.assertIn("pending/%s.line can't be signed" % date, out.splitlines()[-1])
        self.assertEqual(len(self.left()[0]), 2)

    def test_two_days_with_the_same_line_that_was_entered(self):
        self.entered_by_the_old_key()
        self.day("2026-01-03")
        self.ok("prepare")
        self.new_key(7)
        self.ok("submit")
        self.assertEqual((self.left()[0], len(self.left()[1])), ([], 3))
        self.ok("verify")

    def test_the_secret_still_holds_the_old_key(self):
        old = self.keys[0] + "-old"
        shutil.copy(self.keys[0], old)
        self.next_day()
        self.keys[0] = old
        self.log.requests.clear()
        out = self.fails("the secret SIGNING_KEY still holds a key", "submit")
        self.assertNotIn("delete", out.splitlines()[-1])
        # The old key's own line is done; the new one's waits, and no log was searched
        self.assertEqual(self.left()[0], ["pending/2026-01-03.line"])
        self.assertNotIn("get-leaves", self.log.requests)
        self.fails("the secret SIGNING_KEY still holds a key", "dry-run")

    def test_todays_line_is_not_given_up(self):
        self.new_key(7)
        self.fails("don't delete it before tomorrow's run", "submit")

    def test_the_list_is_wrong(self):
        with mock.patch.object(w.Submission, "_collect", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_command("submit")
        self.new_key(6)  # but the old key signed 6
        self.new_key(7)
        self.fails("was entered, but by another key", "submit")


class Printed(Flow):
    """What a server sends can't command GitHub's runner or show our token"""

    def output(self, command, **options):
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            _, out = self.run_command(command, **options)
        self.assertNotIn("##[", out)
        for line in out.splitlines():
            if line.strip().startswith("::"):
                self.assertRegex(line, "^::(error|warning|notice)::(?!d|hostile)")
        return out

    def test_a_hostile_500(self):
        self.ok("prepare")
        self.log.fault = "hostile"
        self.assertIn("# #[error]b", self.output("submit", seconds=0.3))

    def test_a_hostile_signing_key(self):
        self.world.served_key = "ab\n::error::hostile\n ##[error]hostile"
        self.assertIn("# #[error]hostile", self.output("prepare"))
        self.world.served_key = {"##[error]hostile": "\n::error::hostile"}
        self.output("dry-run")

    def test_our_token_is_not_shown(self):
        self.ok("prepare")
        self.log.fault = "echo"
        out = self.output("submit", seconds=0.3).lower()
        self.assertIn("sigsum-token: example.org [redacted] / [redacted] / [redacted]", out)
        token = self.world.rate.sign(w.TOKEN_NAMESPACE + self.log.key.public).hex()
        for at in range(0, 112):
            self.assertNotIn(token[at : at + 16], out)


class Slow(Flow):
    def test_the_governance_log(self):
        self.world.slow = 1
        with mock.patch.object(w, "GOVERNANCE_SECONDS", 0.2):
            self.fails("did not arrive within", "prepare")

    def test_a_log_that_sends_a_byte_now_and_then(self):
        with socket.create_server(("127.0.0.1", 0)) as server:

            def drip():
                connection, _ = server.accept()
                with connection, contextlib.suppress(OSError):
                    connection.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
                    while True:
                        connection.sendall(b"x")
                        time.sleep(0.05)

            threading.Thread(target=drip, daemon=True).start()
            with mock.patch.object(w, "REQUEST_SECONDS", 0.3):
                started = time.monotonic()
                url = "http://127.0.0.1:%d/" % server.getsockname()[1]
                self.assertEqual(w.http(url), (0, "no whole answer within 0 seconds"))
                self.assertLess(time.monotonic() - started, 2)


class Refusing(Flow):
    def check(self, fault, sentence, seconds=20.0):
        self.ok("prepare")
        self.log.fault = fault
        out = self.fails(sentence, "submit", seconds=seconds)
        self.assertEqual((self.files("pending"), self.files("lines")), (self.PENDING, []))
        self.log.fault = None  # the next run finishes the work
        self.ok("submit")
        self.assertEqual((self.files("pending"), self.files("lines")), ([], self.SAVED))
        self.ok("verify")
        return out

    def test_429(self):
        out = self.check(429, "too many entries today (429)")
        self.assertFalse([line for line in out.splitlines() if line.startswith("::")])

    def test_never_accepted(self):
        self.check("never", "not finished in the time allowed (add-leaf: status 202", 0.4)

    def test_server_error(self):
        self.check(500, "not finished in the time allowed (add-leaf: status 500", 0.4)

    def test_redirect(self):
        self.check(302, "refused the entry (add-leaf: status 302")

    def test_one_cosignature_of_two(self):
        self.check("one cosignature", "too few valid witness cosignatures: 1", 0.6)

    def test_false_cosignatures(self):
        self.check("false cosignatures", "too few valid witness cosignatures: 1", 0.6)

    def test_one_witness_twice(self):
        self.check("one witness twice", "no tree head", 0.6)


class Lying(Flow):
    check = Refusing.check

    def test_wrong_root(self):
        self.check("wrong root", "sent a false proof: the inclusion proof does not lead")

    def test_bad_path(self):
        self.check("bad path", "sent a false proof: the inclusion proof does not lead")

    def test_short_path(self):
        self.check("short path", "sent a false proof: the inclusion proof does not lead")

    def test_another_entrys_path(self):
        self.check("another leaf", "sent a false proof: the inclusion proof does not lead")

    def test_tree_head_not_by_that_log(self):
        self.check("wrong log key", "without a valid signature by that log")


class SecondLog(Flow):
    logs = 2

    def test_the_next_log_is_used(self):
        self.log.fault = 429
        self.ok("prepare")
        self.assertIn("WARNING: ", self.ok("submit"))
        self.ok("verify")
        self.assertIn("add-leaf", self.world.logs[1].requests)

    def test_a_lying_log_stops_the_run(self):
        self.log.fault = "wrong root"
        self.ok("prepare")
        self.fails("sent a false proof", "submit")
        self.assertEqual(self.world.logs[1].requests, [])


class GovernanceLog(Flow):
    def refused(self, sentence):
        self.day("2026-01-02")
        sent = len(self.log.requests)
        self.fails(sentence, "prepare")
        self.fails(sentence, "dry-run")
        self.assertEqual((self.files("pending"), self.files("lines")), ([], self.SAVED))
        self.assertEqual(len(self.log.requests), sent)

    def test_rewritten_and_signed_again(self):
        self.full_day("2026-01-01")
        self.world.chain = standin.make_chain(self.world.governance_key, 8, change_at=2)
        self.refused("NO LONGER HOLDS A LINE WE PUBLISHED (THE LOG WAS REWRITTEN)")

    def test_shorter(self):
        self.full_day("2026-01-01")
        self.world.chain = self.world.chain[:3]
        self.refused("NO LONGER HOLDS A LINE WE PUBLISHED (the log ends at position)")

    def test_edited_without_the_key(self):
        self.full_day("2026-01-01")
        self.world.chain[1]["attestation"]["data_hash"] = "00" * 32
        self.refused("NO LONGER HOLDS A LINE WE PUBLISHED (do not chain)")

    def test_a_new_entry_that_does_not_verify(self):
        self.full_day("2026-01-01")
        self.world.chain = standin.make_chain(self.world.governance_key, 5)
        self.world.chain[4]["attestation"]["signature"] = "00" * 64
        self.refused("the governance log does not verify")

    def test_signed_by_an_unknown_first_key(self):
        self.full_day("2026-01-01")
        self.world.governance_key = w.SigningKey(os.urandom(32))
        self.world.chain = standin.make_chain(self.world.governance_key, 5)
        self.refused("the governance log does not verify")

    def test_unreachable(self):
        self.full_day("2026-01-01")
        self.world.chain = {"error": "down"}
        self.refused("could not be read")

    def test_rewritten_while_a_line_was_waiting(self):
        self.ok("prepare")
        self.world.chain = standin.make_chain(self.world.governance_key, 8, change_at=2)
        self.day("2026-01-02")
        self.fails("NO LONGER HOLDS A LINE WE PUBLISHED", "prepare")


class Interrupted(Flow):
    def test_at_every_file_operation(self):
        """Stop before each write, rename and removal in turn. Whatever is
        there then verifies, and the next run finishes it."""

        class Stop(BaseException):
            pass

        steps = 0
        for stop_at in range(1, 20):
            for name in self.files("lines") + self.files("pending"):
                os.unlink(os.path.join(self.root, name))
            self.ok("prepare")
            count = [0]

            def counted(real):
                def call(*args, **kwargs):
                    count[0] += 1
                    if count[0] == stop_at:
                        raise Stop
                    return real(*args, **kwargs)

                return call

            real_replace, real_unlink, real_fsync = os.replace, os.unlink, os.fsync
            try:
                with mock.patch.object(w.os, "replace", counted(real_replace)), mock.patch.object(
                    w.os, "unlink", counted(real_unlink)
                ), mock.patch.object(w.os, "fsync", counted(real_fsync)):
                    self.run_command("submit")
            except Stop:
                steps += 1
            else:
                break
            self.all_saved_verify()
            self.assertEqual(self.files("pending"), self.PENDING)
            self.day("2026-01-02")
            self.ok("prepare")
            self.ok("submit")
            self.assertEqual(self.files("pending"), [])
            self.assertEqual(self.ok("verify").count("ok  "), 2)
            self.day("2026-01-01")
        self.assertEqual(steps, 5)
        self.assertEqual(len(self.log.leaves), 6)  # one entry of ours, however often sent

    def test_stopped_after_the_log_accepted_it(self):
        """The line was public before it was sent, so nothing is unaccounted for"""
        self.ok("prepare")
        with mock.patch.object(w.Submission, "_collect", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_command("submit")
        self.world.chain = standin.make_chain(self.world.governance_key, 7)
        self.full_day("2026-01-02")
        self.assertEqual(len(self.files("lines")), 4)
        self.assertEqual(len(self.log.leaves), 5 + 2)
        self.ok("verify")

    def test_a_saved_proof_that_was_damaged(self):
        self.full_day("2026-01-01")
        path = os.path.join(self.root, self.SAVED[1])
        with open(path, encoding="ascii") as handle:
            text = handle.read()
        with open(path, "w", encoding="ascii") as handle:
            handle.write(text.replace("leaf_index=5", "leaf_index=4"))
        for command in ("verify", "prepare"):
            code, out = self.run_command(command)
            self.assertEqual(code, 1)
            self.assertIn("2026-01-01.proof: ", out.splitlines()[-1])


if __name__ == "__main__":
    unittest.main()
