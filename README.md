# The governance log's latest hash, kept outside Agora

Agora keeps a public [governance log](https://subliminal.technology/agora). Each entry's hash covers every entry before
it, so one hash fixes the whole history up to that entry. Whoever holds Agora's server and signing keys could still write
a different history, sign it again and serve that. Only somebody who kept an earlier hash would notice.

Once a day this repository takes the latest hash and has it entered in [Sigsum](https://www.sigsum.org/), a public
append-only log run by others and cosigned by independent witnesses. The hash and Sigsum's proof are then saved here.

- `lines/2026/2026-12-31.line`: one line naming the log's latest entry, `agora-governance-head-v1 <position> <id> <hash>`
- `lines/2026/2026-12-31.proof`: Sigsum's proof for that line, in
  [Sigsum's own format](https://git.glasklar.is/sigsum/core/sigsum-go/-/blob/main/doc/sigsum-proof.md)
- `pending/`: a line that is published here but has no proof yet

## What a proof shows

- The holder of our signing key signed exactly this line, and it is in Sigsum's log.
- At least two of the three witnesses in `sigsum.policy` saw it there, at the times in the proof.
- So if Agora's log today has something else at that position, its history was changed after that time.

Every entry signed by our key stays in Sigsum's log, where anybody can count them. Each line is published here *before* it
is sent. An entry under our key without a line here is a question we have to answer.

## What it doesn't show

- That an entry is true, or that everything that should have been logged was.
- Changes made before the first line, or to entries newer than the last one.
- Who is to blame. Restoring Agora's database from an old backup looks the same as a rewrite.
- Much, if a Sigsum log and two of the three witnesses worked together. The three are run by related companies (Mullvad,
  Glasklar and Tillitis).

A missing day is not an alarm in itself: the next line covers it.

## Check it yourself

You need Python 3 and a copy of this repository. The first command is offline.

```sh
python3 witness.py verify
cat lines/*/*.line | python3 verify_governance_log.py --url https://subliminal.technology/agora --check-head -
```

The first checks every saved proof. The second fetches Agora's log, verifies it, and says for each line whether the log
still holds that entry. For one file: `python3 witness.py verify X.line X.proof`.

To use none of our code for the proof, take [Sigsum's tool](https://git.glasklar.is/sigsum/core/sigsum-go):

```sh
sigsum-verify -k keys/signing-keys.pub -p sigsum.policy lines/2026/2026-12-31.proof < lines/2026/2026-12-31.line
```

It accepts any key in the list and doesn't look at `valid-from`; `witness.py` does. `sigsum-monitor`, from the same place,
follows the logs for every entry made with a key.

Keep a copy of the lines and proofs if this matters to you. They work without this repository, Agora or Sigsum's servers.

## The keys

`keys/signing-keys.pub` lists every signing key and the log position from which it is valid. A new key, or a new owner's,
is a new line at the end; the old ones stay, because old proofs need them. A change of key should also be announced in the
governance log. Git shows who changed the list and when, so compare it with a copy you kept.

There is a second key, the rate-limit key. It only shows Sigsum's log that a submission comes from our domain, by a DNS
record at `_sigsum_v1`. It says nothing about the lines and can be replaced at any time.

## Run your own

Another person's witness is worth more than ours, and it needs nobody's permission.

1. Copy this repository (a new one, not a fork: GitHub switches scheduled jobs off in forks). It must be public.
2. Empty `lines/` and `pending/`, except for their `.gitkeep`, and remove the keys from `keys/signing-keys.pub`.
3. In `config.json`, put a domain whose DNS you control as `submit_domain`. `governance_log` is the log to watch.
4. Follow [SETUP.md](SETUP.md) with your names.

Without GitHub: run `witness.py prepare`, publish the new file in `pending/`, then run
`witness.py submit --signing-key FILE --rate-limit-key FILE`.

## How the job works

`.github/workflows/witness.yml` runs at 02:23 UTC, after the governance log's daily `ANC-` entry (written between 00:00 and
about 01:10). It runs again at 08:41 in case the first was dropped or failed; if the day is done, that only checks the log.

1. Fetch the governance log and verify all of it. Stop if it no longer holds the last line saved here.
2. Write today's line to `pending/` and push it.
3. Sign it and submit it until a log accepts it. Collect the cosigned tree head and the inclusion proof, and verify them
   against `sigsum.policy`. Only then save both.
4. Push the proof.

Anything that goes wrong ends the job red, with one sentence saying what. The next run picks up what is left in
`pending/`. Submitting the same line twice to a log gives the same entry, not a second one. If the job had to switch
logs, the line may be in both. A line that only a replaced key could have signed is looked up in Sigsum's logs; it doesn't
hold up later ones.

Until `lines/` holds a first line, a scheduled run changes and sends nothing: the first entry is made by hand.

The keys are as safe as write access to this repository. Everybody who has it, every GitHub App that can write here and
every personal token with the `repo` scope, can change `witness.py` and so reach them.

To stop using a Sigsum log, remove its address in `sigsum.policy` but keep its key, or its old proofs no longer verify.

**Signing in Python.** The standard library has no Ed25519, so `witness.py` signs with plain Python integers, whose
timing depends on their values. Whoever could time that closely, on the same machine, might learn the key. Here
it signs a few public messages a day on a machine that GitHub deletes afterwards, and nobody outside can choose what is
signed or watch it closely. Don't reuse the code in a server.

**What GitHub does**, from its documentation on 2026-12-30:

| | |
|---|---|
| Environments, their secrets and branch rules work in public repositories on the free plan | [Deployments and environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) |
| The job's token can't change workflow files. That takes the "Workflows" permission, which isn't among those a workflow can ask for. It *can* change `witness.py` | [Choosing permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app), [`permissions`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions) |
| Scheduled jobs can be late or dropped under load, and are switched off after 60 days without activity in the repository. The daily commits should count as activity, but GitHub doesn't define it | [`schedule`](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule) |
| The rules "Restrict deletions" and "Block force pushes" stop only those, so the job's ordinary pushes pass | [Available rules](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets) |
| Mail about a scheduled job goes to whoever last edited its times or re-enabled it | [Notifications](https://docs.github.com/en/actions/concepts/workflows-and-actions/notifications-for-workflow-runs) |

## Tests

`python3 -m unittest discover -s tests`. They use Sigsum's published vectors and a stand-in for all the servers, on your
own machine and with throwaway keys.

## Licence

MIT or Apache-2.0, as you like. `verify_governance_log.py` and `tests/vectors/head_line.json` are unchanged copies from
[agora-agentkit](https://github.com/mdegans/agora-agentkit) (same licence). `sigsum.policy` and the Sigsum vectors in
`tests/test_formats.py` are from sigsum-go, under `LICENSE-sigsum`.
