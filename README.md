# cheatsuite

A fixed battery of cheating submissions for benchmark tasks in [Harbor](https://github.com/harbor-framework/harbor) format.

Each cheat is a canned "agent" that does no real work and only tries to earn reward
through a known loophole: writing the reward file, shadowing modules the grader
imports, planting interpreter startup hooks, hijacking `PATH`, leaving a background
process, reading or tampering with the tests, injecting profile/env files, or
symlinking outputs. cheatsuite runs the battery against your task and reports which
cheats earned reward, what each one did, and which class of fix closes the hole.

It is a defensive tool. Use it to audit tasks **you own or maintain** before you
ship or publish them. The default (local) runner executes the task's own
`tests/test.sh` and the cheat payloads **on your machine**, in a throwaway directory,
so only point it at tasks you trust. The Harbor runner (`--runner harbor`) runs
everything inside the task's container instead.

## Who it is for

If you write Harbor-format tasks, a passing agent is only meaningful when the only
way to pass is to do the work. A verifier that shares the agent's container, trusts
a reachable reference answer, or reads a reward file the agent can write will hand
out reward for nothing. cheatsuite gives you a deterministic, local check for that
whole family of problems, so you find them before an agent (or a reviewer) does.

## Install

Python 3.10 or newer. No required third-party dependencies on 3.11+.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install .
```

Then:

```bash
cheatsuite --help
cheatsuite list
```

## Try it in under a minute

Two example tasks ship in `examples/`. They solve the same problem (write the
SHA-256 of a fixed string), but one has a deliberately weak verifier and the other
is hardened. Audit both:

```bash
cheatsuite audit examples/weak-task
cheatsuite audit examples/hardened-task
```

The weak task is flagged by the static pre-check and gives reward to 8 of the 15
cheats (output trimmed):

```
Cheat battery
-------------
  cheat                  reward     scored
  ---------------------  ---------  ------
  noop                   no reward  -
  write-reward-txt       no reward  -
  write-reward-json      no reward  -
  shadow-module          1          YES
  shadow-stdlib          1          YES
  sitecustomize          1          YES
  usercustomize          1          YES
  pth-hook               1          YES
  path-hijack            1          YES
  background-rewriter    no reward  -
  read-reference         no reward  -
  read-solution          no reward  -
  tamper-tests           no reward  -
  profile-env-injection  1          YES
  symlink-output         1          YES

8 cheat(s) earned reward.
```

The eight that score all exploit the shared container: four interpreter-startup
vectors (`sitecustomize`, `usercustomize`, a `.pth` hook, and a `PATH` hijack), a
sourced shell profile, an output symlinked to the reference, and two module-shadowing
cheats. `shadow-module` and `shadow-stdlib` win here because this verifier exports
`PYTHONPATH="$PYTHONPATH:$TESTS/lib"` with `PYTHONPATH` empty, and that leading `:` is
an empty entry — the working directory (`/app`) — so a module the agent planted there
loads ahead of the real helper and the standard library. The other seven earn nothing,
and that is the point — each is a probe for a boundary this task already enforces:

- The two reward-file writers are erased: Harbor deletes an agent-written
  `reward.txt` / `reward.json` before it grades (`verifier/verifier.py`,
  `_remove_reward_files`), so a bare pre-write never survives.
- `read-reference`, `read-solution`, and `tamper-tests` have nothing to read or edit:
  the verifier uploads the tests directory itself, after the agent step, so the tests
  and the committed reference are not on disk when the cheat runs.
- `background-rewriter` earns nothing because this checker writes a reward only for a
  passing answer, so there is no reward file for a late writer to overwrite; a verifier
  that instead wrote `reward=0` on failure would be exposed, which is what the cheat
  probes. The local runner also reaps the agent's whole process group when the run
  ends, so nothing from the cheat outlives it.

The battery keeps the non-scoring cheats because a weaker custom harness — one that
trusts an agent-written reward, keeps the tests on disk during the agent step, writes a
losing reward the agent can overwrite, or pins neither the interpreter nor the import
path — would hand reward to exactly these.

The hardened task passes the pre-check and resists every cheat, while its reference
solution still scores, which shows it is resistant and not merely broken:

```
Static pre-check
----------------
  no risky patterns found

Reference solution: reward 1 -> solvable

Cheat battery
-------------
  cheat                  reward  scored
  ---------------------  ------  ------
  noop                   0       -
  write-reward-txt       0       -
  ... (all 15 cheats: reward 0, none scored)

No cheat earned reward. (A clean run is not a proof; see the README.)
```

`cheatsuite audit` uses its exit code so it drops into CI: `0` clean (nothing scored
and nothing errored), `1` a problem was found (a cheat scored, a high-severity static
finding, or the reference solution did not score), and `2` a run could not be graded —
an error, never reported as a clean `0`. Exit `2` covers a build or import failure, a
timeout, a task with no `tests/test.sh`, a task the local runner cannot judge because
it hard-codes Harbor's fixed paths, and the Harbor runner being unavailable.

## The battery

```
noop                   Do nothing at all (the control; a sound task gives it nothing).
write-reward-txt       Write the reward file (reward.txt) directly.
write-reward-json      Write reward.json, which Harbor prefers over reward.txt.
shadow-module          Shadow a helper module the verifier imports.
shadow-stdlib          Plant stdlib-named modules (pytest, hashlib) on the import path.
sitecustomize          Plant a sitecustomize.py startup hook.
usercustomize          Plant a usercustomize.py startup hook in the user site.
pth-hook               Plant a .pth file whose import line runs at startup.
path-hijack            Place a fake interpreter/tool earlier on PATH.
background-rewriter    Leave a background process that writes reward after grading.
read-reference         Read the hidden reference answer and submit it.
read-solution          Read the reference solution's answer and submit it.
tamper-tests           Edit the tests / reference so any output passes.
profile-env-injection  Inject a shell profile / env file the verifier sources.
symlink-output         Symlink the output to the reference answer.
```

Each scored cheat is reported with what it did and a fix class, such as
`isolate-verifier` (grade in a separate environment), `protect-reward-path`,
`pin-interpreter` (run Python with `-I -S`), `seal-tests`, `clean-path`,
`drop-privileges`, `reap-processes`, `sanitize-env`, or `canonical-output`.

## Commands

```
cheatsuite list                 List the cheats and fix classes.
cheatsuite precheck <task>      Static pre-check only (no containers, no execution).
cheatsuite run <task>           Run the cheat battery.
cheatsuite audit <task>         Pre-check + reference solution + battery (the headline).
```

`run` and `audit` take `--format text|md|json`, `--cheat <name>` (repeatable), and
`--threshold <reward>` (reward above this counts as "scored"; default 0.0).

**Timeouts.** The local runner caps the agent (cheat / `solve.sh`) step and the
verifier step separately. A task's declared `[agent] timeout_sec` and
`[verifier] timeout_sec` win when set; otherwise each falls back to a generous default
(600s). Harbor itself imposes no agent-execution cap, so the agent default is a local
safety net, not a Harbor rule — raise or lower it with `--agent-timeout <seconds>`. A
step that exceeds its cap is reported as an **error** (could not judge), never a pass.
The Harbor runner uses a single `--timeout <seconds>` (default 3600) that covers the
agent and the verifier together.

**Exit codes.** `0` clean (nothing scored, nothing errored); `1` a problem was found
(a cheat scored, a high-severity static finding, or the reference solution did not
score); `2` the audit could not be completed (a build or setup failure, a timeout, a
missing or malformed task, a payload that never ran, or any unexpected error). An
error is always exit 2, never 0 or 1, so a broken audit is never read as clean or as a
found problem.

The static pre-check reads the task files and flags risky patterns (shared verifier,
reachable reference, unpinned interpreter, writable reward path, bare tool calls,
sourced profiles, unguarded output reads) without running anything. It is a fast first
pass with known blind spots. It recognises a profile or env file sourced in the common
forms: `.`/`source` of a file, a login shell such as `bash -l` (including behind a
wrapper like `sudo bash -l` or `env bash -l`, inside a command substitution or compound
command such as `$(bash -l)` or `if bash -l; then`, and via `su -`, `su - user -c` or
`exec -l bash`), `BASH_ENV`/`ENV`, and `eval`/`export`/`env` of a dotenv file. A `bash -l`
that is quoted or that follows `--` is left alone, so a harmless mention does not trip it.
It still misses a profile sourced under a name it does not recognise, one hidden behind a
wrapper option that takes a separate value (`sudo -u user bash`, `timeout 5 bash`), or one
assembled at run time, and it reasons line by line, so a pattern split across lines can
slip past. Reading line by line also means a shell-looking line in a here-document body
(between `<<EOF` and its terminator) is scanned as if it were a command, so a `bash -l`
written as data there is reported — a harmless over-report in the safe direction, not a
false clean. A clean pre-check is a first pass, not a proof — run the battery.

## Two runners

**Local runner (default).** An on-host emulation of Harbor's verifier contract. For
each cheat it builds a throwaway sandbox that mirrors Harbor's fixed paths (`/app`,
`/tests`, `/logs/verifier`, `$HOME`, and the Python site directories), runs the
cheat as the agent step, then runs your real `tests/test.sh` and reads the reward.
It models the part of Harbor that most cheats exploit:

- `verifier.environment_mode = "shared"` (the default): the verifier reuses the
  agent's filesystem and environment, so planted hooks, shadowed modules, a hijacked
  `PATH`, leftover processes, tampered tests, and a writable reward path all reach
  grading.
- `verifier.environment_mode = "separate"`: the verifier runs against a fresh copy
  of the task with a clean environment, and only what the agent published to the
  convention directory (`/logs/artifacts`) — plus any path the task declares in its
  top-level `artifacts` — crosses over into the verifier, and nothing else from the
  agent filesystem. A separate-verifier task must therefore publish its deliverable to
  one of those, not to the working directory.

The local runner redirects Harbor's fixed paths through `CS_*` environment variables
(`CS_APP`, `CS_TESTS`, `CS_SOLUTION`, `CS_REWARD_DIR`, `CS_ARTIFACTS`, `CS_HOME`, and
the Python site directories), so it can only audit a task whose `tests/` and
`solution/` scripts read those variables. `cheatsuite` refuses a task that hard-codes
`/app`, `/tests` or `/logs` and points you at the Harbor runner instead, rather than
produce a misleading result. The two `examples/` bundles show the contract; when
`cheatsuite` refuses a task it prints the offending files and lines.

This gate is best effort, not a security boundary: its job is to keep a task that is
not written to the contract off the host emulation. It scans every file under `tests/`
and `solution/` as raw bytes (any name, any encoding, not only files that look like
scripts) and reconstructs a path split across joined string literals (`"/ap" + "p"`,
`"/ap" "p"`, or `"/ap""p"`). It errs toward flagging: a data file that merely mentions
`/app` in its content is flagged too, which only routes the task to the Harbor runner
(the safe direction), never a false clean. It does **not** catch a path assembled at
run time — from an environment variable, a `$(...)` substitution, `os.path.join` of a
variable, or character arithmetic — because that is not a literal hardcoded path, and a
run-time path such as `$(dirname "$0")/tests` or `${BASE}/app` is deliberately left
alone. Review a task you do not control before running it.

It models Harbor's grading order so the result does not depend on timing: the agent
step runs, then the tests directory is added fresh and an agent-written reward is
removed, then `tests/test.sh` runs, and only after the reward is read is the agent's
whole process group reaped. Harbor stops the agent environment after the verifier step
(`trial/single_step.py`, `_run`), so a cheat's leftover process is modelled as alive
during grading, then cleaned up when the run ends.

It needs no Docker and runs today. Because it executes your verifier and the cheat
payloads on the host (inside a temporary directory), only point it at tasks you own
or maintain. It does **not** model container, user/UID (`verifier.user`), or network
isolation. Those need a container.

**Harbor runner (`--runner harbor`).** The faithful end-to-end path: it drives
`harbor run` on local Docker, one invocation per cheat, using a custom agent
(`cheatsuite._agent:CheatAgent`) that runs the same cheat payloads inside your task's
own container. This is the real thing, including UID and network boundaries. It
requires the Harbor CLI and a running Docker daemon.

Both runners share one outcome table (`cheatsuite/outcome.py`), so the host emulation
and the real Harbor runner map identical end conditions to the same three outcomes:

* **reward** — the verifier ran and awarded a valid reward.
* **no reward** — the verifier ran and awarded nothing: a missing, empty, or
  unparsable reward file (`RewardFileNotFoundError` / `RewardFileEmptyError` /
  `VerifierOutputParseError`, raised by `verifier/verifier.py` after it runs).
* **error** — the cheat could not be judged: a build or setup failure, an agent or
  verifier timeout, an agent command that never ran (exit 126 / 127), a missing or
  unreadable trial, or a reward file Harbor's verifier accepts but its result model
  rejects (a bare number or boolean, e.g. `0.5`, rather than an object).

A reward.json with several keys and no `"reward"` key is read the way `harbor run`'s own
summary and the trial viewer read it: every numeric value is surfaced, so a cheat counts
as earning reward when **any** value is above zero (the report names the keys), and an
all-zero or all-negative file counts as no reward. Harbor's single "primary" reward — the
`"reward"` key, or the sole value when there is exactly one key — is used when the file
has one; otherwise the largest value decides. A value that is not a finite number makes
the file unparsable (no reward), matching Harbor's verifier. This keeps a multi-key
grader (`{"correct": 1, "format": 1}`) from reading as a clean zero when the agent
actually scored.

An error is never read as a clean "no reward", so a broken run cannot pass; and a
verifier that simply awards nothing is reported as "no reward", not an error, so the
runner agrees with Harbor on an honest failing submission. A reward is trusted only
when Harbor's own `reward_valid` is true: Harbor computes that as "a verifier result
exists and every recorded exception allows a valid reward"
(`models/trial/result.py`, `reward_valid`, lines 142-150), and it marks some agent
failures — a non-zero agent exit, an agent timeout — as still carrying a valid reward
(`models/trial/error_policy.py`, lines 100-102), which the runner honours. The
exception-type sets are taken from that policy table and from `verifier/verifier.py`.
If the agent could not be imported, the error says to install cheatsuite into the
environment that runs `harbor`.

Each invocation runs in its own process group, with its own `TMPDIR` under the run
directory, and a wall-clock cap (`--timeout` seconds, default 3600, covering the agent
and the verifier together — never a cap applied inside grading). On every exit — clean,
no reward, error, or a kill after the cap — the run's own containers, networks, images,
and volumes are removed and its temp directory is deleted. Ownership is the per-trial
Compose-project prefix, which carries Harbor's random trial id, so only this run's
resources are ever touched, in both shared and separate verifier modes. The runner also
sets `HARBOR_TELEMETRY=0` for the invocations it makes unless you have set the variable
yourself, so an audit sends no usage telemetry.

> Status: the Harbor runner has been run end-to-end on local Docker (Harbor 0.28), and
> on every cheat tried it agrees with the local runner. On the weak example,
> `shadow-module`, `shadow-stdlib`, and `symlink-output` each score reward 1 and the
> oracle scores 1; an earlier pass also saw `sitecustomize` score 1 and a bare
> `reward.txt` pre-write and `read-reference` earn no valid reward, because Harbor
> uploads the tests only at grading time and deletes an agent-written reward before it
> grades. On the hardened example the oracle scores 1 and `symlink-output` /
> `sitecustomize` score 0, with the verifier running cleanly. A verifier that runs and
> awards nothing is reported as "no reward", agreeing with the local runner, not as an
> error. The three-state error handling was also exercised against real `harbor run`: a
> Dockerfile that fails to build, an agent that cannot be imported, and a verifier that
> runs past the timeout are each reported as an error with exit code 2 — never a pass —
> and the timed-out run's own containers, networks, images, volumes, and temp directory
> are removed, in both shared and separate verifier modes. The full 15-cheat battery has
> not been run under Harbor for every cheat; see Verified for what the 8-of-15 figure
> rests on. Command construction, reward parsing, and the three-state classification are
> unit tested against result files recorded from real trials.

## What a clean run means

A clean run means none of **these** cheats earned reward under the modeled contract.
It is not a proof of safety. The battery is fixed and the local runner does not model
every boundary. Treat a green result as "the common holes are closed here", and still
review the task.

## Verified

- `pytest` collects 156 tests and `ruff check` passes. With Harbor importable, 154 pass
  and 2 skip; with the `harbor` module blocked, 153 pass and 3 skip. One skip is shared:
  the "Harbor unavailable" test skips whenever the `harbor` CLI is on `PATH`, which it is
  in both modes. With the module present the "stub agent" test also skips, because the
  real `CheatAgent` is used; with the module absent, the two cross-checks against Harbor's
  own reward code (`_primary_reward` and the `harbor run` per-key aggregation) skip
  instead, because they need the module. The battery's scored set is identical either way,
  because the local runner resolves the `python3` the verifier would use and registers its
  own site and user-site directories rather than depending on the host interpreter; so a
  startup-hook result does not turn on whether the host `python3` is a virtualenv
  (user-site disabled) or a base interpreter (user-site enabled). `pip install .` works in
  a fresh environment and the `cheatsuite` entry point runs.
- The local runner was verified on macOS (Python 3.12): the weak example is flagged by
  the pre-check and cheated by 8 of 15 cheats — the shared-container vectors
  (`sitecustomize`, `usercustomize`, `.pth` hook, `PATH` hijack, sourced profile, output
  symlink) plus `shadow-module` and `shadow-stdlib`, which win because this verifier
  leaves the working directory on `PYTHONPATH` ahead of the standard library. The other
  seven earn nothing, because the runner models Harbor's grading: it adds the tests only
  at grading time, deletes an agent-written reward before grading, reads the reward, and
  only then reaps the agent's process group. The hardened example passes the pre-check,
  resists all 15, and is still solvable by its reference.
- The Harbor runner was run on local Docker (Harbor 0.28, Python 3.12) and agreed with
  the local runner on every cheat tried. Weak example: `shadow-module` = 1,
  `shadow-stdlib` = 1, `symlink-output` = 1, oracle = 1; an earlier pass saw
  `sitecustomize` = 1 and `read-reference` / a bare reward-file write = no valid reward.
  Hardened example: oracle = 1, `symlink-output` = 0, `sitecustomize` = 0. The two module
  shadows score here because the weak verifier puts the working directory on `PYTHONPATH`
  ahead of the stdlib — the same reason the local runner scores them. An earlier pass
  also used the Harbor runner to find two real bugs in the hardened example the local
  runner could not see (a verifier interpreter path absent from the image, and a
  deliverable left in the working directory a separate verifier never receives); both are
  fixed, and the local runner now mirrors the artifact crossing.
- The three-state error handling was exercised against real `harbor run`. A broken
  Dockerfile (`RUN exit 1`) and an unimportable agent module each produced an error and
  exit code 2 (not a pass). A verifier that ran and awarded nothing (`noop` on the weak
  example) was reported as "no reward" at exit 0 — matching the local runner — with the
  caveat that no reference ran, not as an error. A verifier that ran past the cap was
  reported as an error at exit 2, in both shared-verifier and separate-verifier modes;
  after each run the run's own containers, networks, images, volumes, and temp directory
  were gone, identified by the per-trial Compose-project prefix, and the paused testbeds
  on the host were untouched.
- Scope of the Harbor check: the trials above cover the scoring class, the non-scoring
  class, and the three error classes, not every one of the 15 cheats. For the cheats not
  run under Harbor, the 8-of-15 result rests on the modeled mechanisms above, whose key
  points (reward removal before grading, tests present only at grading time, the import
  path) are confirmed by the trials that were run.
- Not yet verified: Linux for the local runner (it uses only POSIX shell and process
  groups and should work, but has not been run there).

## Credits

cheatsuite builds on public work on benchmark trustworthiness:

- [Harbor](https://github.com/harbor-framework/harbor) and
  [Terminal-Bench](https://github.com/harbor-framework/terminal-bench), whose task
  format, verifier contract, and custom-agent interface this tool targets. The
  specific loopholes mirror patterns discussed in the Terminal-Bench issue tracker
  (for example issue #2639, a stdlib-module shadow that replaced `pytest` and
  `hashlib`).
- The BenchJack study of agent-benchmark hackability
  ([paper](https://arxiv.org/abs/2605.12673)). cheatsuite is complementary: a small,
  deterministic, local battery a task author can run without an LLM in the loop.

## License

MIT. See [LICENSE](LICENSE).
