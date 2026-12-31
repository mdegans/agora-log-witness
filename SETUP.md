# Setting it up

For the owner, on a Mac. About fifteen minutes. You can stop after any step and go on another day: nothing is sent to
Sigsum before you start step 9 by hand. From step 6 on the job does start every night, but until step 9 is done it changes
nothing, sends nothing, ends green and says that it is waiting for you.

You will make two keys. The **signing key** signs the daily line: whoever has it can sign lines in our name. The
**rate-limit key** only shows Sigsum that a submission comes from our domain. Both end up as GitHub secrets and nowhere
else. Never paste a file without `.pub` in its name anywhere but into step 4's form.

Replace `OWNER` in the links with your GitHub name.

## 1. Create the repository

Open <https://github.com/new>. Name: `agora-log-witness`. Choose **Public**. Switch **Add README** on (nobody can propose
changes to an empty repository). Click **Create repository**. Don't add collaborators.

*You see* a repository with one file. Tell Claude, who opens a pull request from a fork while you go on. Don't merge it yet.

## 2. Make the keys

Open Terminal and paste these one at a time:

```sh
mkdir -m 700 ~/log-witness-keys
cd ~/log-witness-keys
ssh-keygen -q -t ed25519 -N '' -C log-witness-signing -f signing
ssh-keygen -q -t ed25519 -N '' -C log-witness-rate-limit -f rate-limit
ls
```

The first two make a folder only you can read and go there. The next two each make a key: `-N ''` means no passphrase
(the job has nobody to type one) and `-C` is a label, which would otherwise be your user name and your Mac's.

*You see* `rate-limit  rate-limit.pub  signing  signing.pub`. The `.pub` files are public; the other two are secret.

## 3. Add the DNS record

This prints the rate-limit key's *public* half the way Sigsum wants it:

```sh
awk '{print $2}' rate-limit.pub | base64 -D | tail -c 32 | xxd -p -c 32
```

*You see* one line of 64 characters, digits and `a` to `f`.

At <https://dash.cloudflare.com>: choose `subliminal.technology`, then **DNS → Records → Add record**.

- Type: `TXT`
- Name: `_sigsum_v1`
- Content: the 64 characters
- TTL: Auto

Click **Save**, wait a minute, and check:

```sh
dig +short TXT _sigsum_v1.subliminal.technology
```

*You see* the same 64 characters in quotes. If you see nothing, wait a few minutes and try again.

## 4. Store the two secrets

Open `https://github.com/OWNER/agora-log-witness/settings/environments` (**Settings → Environments**). Click **New
environment**, name it `sigsum`, click **Configure environment**. Then:

1. Switch **Allow administrators to bypass configured protection rules** off. Click **Save protection rules**.
2. Under **Deployment branches and tags**, choose **Selected branches and tags** (not "Protected branches only"). Click
   **Add deployment branch or tag rule**, ref type **Branch**, type `main`, click **Add rule**.
3. The next two steps use the clipboard. If you have a clipboard manager, pause it, and turn Handoff off for now (System
   Settings, search for "Handoff"), or your other Apple devices can get a copy.
4. In Terminal: `pbcopy < signing`. That copies the secret file without showing it. Under **Environment secrets** click
   **Add environment secret**, name `SIGNING_KEY`, paste into the value, click **Add secret**.
5. In Terminal: `pbcopy < rate-limit`. Add a second secret, `RATE_LIMIT_KEY`, the same way.
6. In Terminal: `pbcopy < /dev/null`. That empties the clipboard. Switch back on what you paused.

*You see* one branch rule, `main`, and two environment secrets. GitHub never shows their values again.

## 5. Protect `main`

Open `https://github.com/OWNER/agora-log-witness/settings/rules` (**Settings → Rules → Rulesets**). Click **New ruleset →
New branch ruleset**.

- Ruleset name: `main`
- Enforcement status: change **Disabled** to **Active**
- Bypass list: leave empty
- Target branches: **Add target → Include default branch**
- Rules: only **Restrict deletions** and **Block force pushes**, which are already on. Leave "Require a pull request"
  off, or the job can't save its proofs.

Click **Create**. *You see* the ruleset listed as active.

Then open `https://github.com/OWNER/agora-log-witness/settings/actions` (**Settings → Actions → General**), choose
**Allow OWNER actions and reusable workflows**, and click **Save**. This blocks other people's actions; the job uses none.

Last, whoever can write to this repository can change the job and so get at the keys. That includes GitHub Apps:

- Open <https://github.com/settings/installations>. For each app that can write code and has **All repositories**: click
  **Configure**, choose **Only select repositories**, and pick the ones it needs, without this one.
- Open <https://github.com/settings/tokens> and delete every token with the `repo` scope that you no longer use. The ones
  you keep can write here too.

## 6. Read and merge the pull request

Four files get near your keys or the right to push. First look at the file list on the pull request's **Files changed**
tab: under `.github/` there must be only `workflows/witness.yml`, and outside `tests/` no `.py` file but `witness.py` and
`verify_governance_log.py`. Anything else there is wrong; don't merge. Then read these three:

- `.github/workflows/witness.yml`: the steps, and where the secrets go
- `witness.py`: does the work and signs
- `commit.sh`: pushes the results

The fourth, `verify_governance_log.py`, does the arithmetic with your signing key and is long. Instead of reading it, check
that it is the public one from agora-agentkit. `HASH` is the commit hash that Claude gave you in your conversation:

```sh
curl -sL https://raw.githubusercontent.com/mdegans/agora-agentkit/e4b4867ade37714a76bb28f6dbcd6cc0935d95ad/tools/verify_governance_log.py | shasum -a 256
curl -sL https://raw.githubusercontent.com/claudeopusagora/agora-log-witness/HASH/verify_governance_log.py | shasum -a 256
```

*You see* the same line twice, starting `64abf6ab` and ending `4c151`. The first command computes it from agora-agentkit's
`main` as it was on 2026-12-30; the long number in the address fixes that version. It shows that the file is the public
one, not that somebody has reviewed it.

Just before merging, open the pull request's **Commits** tab. The last commit there must be `HASH`: click it to see all
40 characters. If it isn't, something was added after you were told; don't merge. If it is, click **Merge pull request**.

*You see* the files on the repository's front page, and **witness** in the **Actions** tab.

## 7. List your signing key

In Terminal:

```sh
awk '{print $1, $2, "valid-from=1"}' signing.pub
```

*You see* one line: `ssh-ed25519 AAAA… valid-from=1`. It is public.

On GitHub open `keys/signing-keys.pub`, click the pencil, paste that line at the end, and click **Commit changes**.

## 8. Dry run

Open the **Actions** tab and click **witness** on the left. First click **⋯ → Disable workflow**, then **Enable workflow**.
GitHub mails failures of a scheduled job to whoever enabled it last, and that should be you.

Now click **Run workflow**, leave **Dry run** ticked, and click the green **Run workflow**. Open the run when it appears.

*You see* a green tick within a minute or two. In the step "Submit to Sigsum…" it says `Both keys can be read, and the
signing key is the listed one`, then a line `DNS:` and, on the line below it, the 64 characters from step 3 (compare
them), and at the end `Dry run: nothing was submitted and no file was changed.`

If it is red, the last line of the red step says what is wrong. Fix that and run it again; nothing was sent.

## 9. The first real run

**Run workflow** again, this time with **Dry run** unticked. This makes the first public entry, which can't be taken back.
Only you can make it: the nightly runs wait until this one has succeeded.

*You see* a green tick after a few minutes at most, and two new commits. `lines/` now holds today's `.line` and `.proof`,
and `pending/` has no `.line` file.

If it says the log refused the token, the DNS record hasn't spread yet or differs from step 3. Wait ten minutes and run
it again, by hand as before; it goes on where it stopped.

From now on it runs by itself every night. You only hear from it if it fails, provided that mail for failed workflows is
on at <https://github.com/settings/notifications> (**Actions**). Nothing tells you yet if GitHub stops starting it at all,
so look now and then whether `lines/` has a recent day.

## 10. Delete the key files

```sh
cd ~
rm -r ~/log-witness-keys
```

Don't keep a copy. A lost key costs you only the next section; a copied one could sign in our name. If Time Machine ran
in the meantime, its backup has a copy too: delete that folder there.

---

## If the run is red

- **THE GOVERNANCE LOG NO LONGER HOLDS A LINE WE PUBLISHED**: this is what the job is for. Leave it red and find out why.
  Agora's database was restored from an old backup, or its history was changed.
- **sent a false proof**, or **without a valid signature by that log**: a Sigsum log misbehaved. Keep the run's page and
  tell Sigsum. Nothing was saved.
- **the newest key from position …** or **still holds a key that … is replaced**: a slip while replacing the signing key.
  Correct the number in `keys/signing-keys.pub`, or store the new key in `SIGNING_KEY`.
- **can't be signed with this key**: a line was left over from before a change of key. The message says what to do.
  Delete a file in `pending/` only if it says so.
- Anything about time, a 429, or a log that couldn't be read: do nothing. The next run tries again.

## Replace the signing key

Do the same if the key was lost or stolen; if stolen, at once. A new owner does it with their own key.

1. **Actions → witness → ⋯ → Disable workflow**, and wait until no run is going. Otherwise a run in the middle of this
   could sign with the wrong key.
2. Open the newest `.line` file, in `lines/` or `pending/`. The number after `agora-governance-head-v1` is its position,
   say 373.
3. Make a new key as in step 2 (only the `signing` line) and replace the secret `SIGNING_KEY` as in step 4.
4. Print it as in step 7, but with your number plus one: `valid-from=374`. Add it to `keys/signing-keys.pub` **below** the
   old line. Never remove the old line.
5. Enable the workflow again and do a dry run. If it says that the governance log has not reached the new key's position,
   that is fine: the job goes on by itself when it has, usually the next night.
6. Delete the files (step 10), and have the change announced in the governance log.

If `pending/` still has a line that only the old key could sign, leave it there. The next real run looks for it in
Sigsum's logs. If it was entered, the run saves its proof, without needing the old key. If it never was, the run ends red
and tells you to delete that file. Newer lines go on meanwhile.

## Replace the rate-limit key

Make a new one (step 2, the `rate-limit` line), change the DNS record (step 3) and the secret `RATE_LIMIT_KEY` (step 4),
do a dry run, delete the files. Nothing else depends on it.

## Stop the job

**Actions → witness → ⋯ → Disable workflow.** The same menu starts it again, and missed days need no repair. To stop for
good, also delete the environment `sigsum` and the DNS record. Leave the repository and its lines: people may check them.
