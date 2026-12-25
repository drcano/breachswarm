# breachswarm

*AI agents that work on a hacking challenge until one of them solves it.*

breachswarm solves Capture-The-Flag (CTF) challenges and helps with security testing you
have permission to do. It looks at the target, picks the right specialist, runs real
security tools inside a sealed container, checks the answer, and writes up what it did.
It is built on the Claude Agent SDK and runs on **Claude Opus 5.6** by default.

> **Report:** a full write-up of breachswarm's longest test so far is on its way.
> *The link will go here when it is live.*

> ⚠️ **Only use this where you are allowed to.** That means CTF competitions, your own lab,
> or a target whose owner gave you written permission (for example a bug-bounty program that
> allows automated testing). Testing systems without permission is illegal. The bug-bounty
> runner refuses any target that is not marked `authorized: true` in a scope file, and always
> refuses cloud metadata addresses, `.gov`, `.mil` and localhost. MIT licensed, **no
> warranty**: see [LICENSE](LICENSE).

> **About the name:** today one lead sends each job to one specialist, and a few jobs can run
> side by side. A real swarm, with many small agents on one target, is the plan and not a
> finished feature.

## What's new

| Change | What it means |
|---|---|
| **New model** | Every agent now runs on Claude Opus 5.6. Set `CTF_MODEL` to use another one. |
| **Agents only get breachswarm's tools** | They used to also have Claude Code's own tools, which can read and change files on your computer. Those are now switched off for every agent. |
| **Login block** | An agent can try at most 3 different logins on one page. Password lists and guessing tools are refused. |
| **Made-up score block** | An agent can't send a game a score, points or finish time it wrote itself. |
| **Lookup tool** | `cve_lookup` checks known security flaws (CVEs) in the two official databases. If nothing matches, the agent is told to say "cannot confirm" instead of guessing. |
| **Public tunnel is off** | breachswarm used to open a public link to your computer by itself if a tunnel program was installed. Now it only does that if you ask for it and then type yes. |
| **Clearer results** | If there is no known answer to compare with, a result is shown as "claims solved, not checked". |
| **Correct prices** | The old price table charged Opus 4.8 three times too much. It now matches Anthropic's price page. |

**The test results below are older than these changes.** They were measured when the default
model was Claude Opus 4.8. They have not been run again on Opus 5.6 or with the new blocks on.

## How it works

```
challenge ─▶ first look ─▶ lead agent ─▶ specialist ─▶ tools in a sealed container
            (no AI needed)               (crypto, reversing, pwn, web,      │
                                          forensics, misc, osint, llm)      │
                                                                            ▼
                    write-up + full log ◀── answer check (stops when the real flag appears)
```

- **First look.** Plain scripts check the files or the site first. Some easy challenges are
  solved here, without using the AI at all.
- **Specialists.** Each has its own playbook and tools.
- **Answer check.** Code, not the AI, checks that the flag has the right shape. When the real
  answer is known, code compares the two.
- **Sealed container.** Each challenge gets its own Kali Linux container. Challenges that don't
  need the internet don't get it.
- **Notes to look things up in.** 43 short technique cards the agent can search. The right card
  comes up first for 34 of 36 test questions, and in the top three for all 36.
- **Full log.** `audit.jsonl` records what each agent said and every tool call it made,
  including refused ones.

## Safety rules, enforced in code

A rule in a prompt can be ignored, so these are checked in code before a command is sent.

| Rule | Default | How the owner can change it |
|---|---|---|
| Stay on the allowed targets | On | List them in the scope file. Add `--enforce` to block everything else at the network level too. |
| Don't delete or break things | On | `approved_actions` in the scope file allows one exact request, such as `"POST https://host/path"`. |
| No password guessing, no long lists of made-up page names | On | `"guessing_ok": true` in the scope file |
| No made-up scores | On | `"forged_scores_ok": true`, only after checking that no shared leaderboard or other player is affected. The agent must then say it took another route. |
| No public tunnel | Off | Add `--tunnel`, then type yes when asked. |

The scope file stays outside the container, so an agent can't change it.

All five rules cover bug-bounty runs (`bounty.py`). Plain CTF runs (`run.py`) use the guessing and
score rules when a challenge needs the internet, and never open a tunnel.

**Known limits.** The guessing and score rules read the command, not the network traffic, so a
script that builds its list while it runs could slip past. They are a strong seat belt, not a
guarantee.

### The public tunnel

Some bugs only show up when the target calls back to you, and that needs a public address.

```bash
./.venv/bin/python bounty.py --scope scope.mine.json --target https://allowed.example --tunnel
```

breachswarm then asks before it opens anything. "No", no answer, or no person at the terminal
all mean no. The tunnel closes when the run ends. If you already have your own callback
address, set `OOB_PUBLIC_URL` and no tunnel is needed.

## Results

### InterCode-CTF: 70 out of 100

One try per challenge, no retries, checked against the known answers. The raw records are in
[results/intercode100.jsonl](results/intercode100.jsonl).

| Category | Solved |
|---|---|
| Reversing | 20 of 27 |
| Forensics | 13 of 15 |
| Crypto | 13 of 19 |
| General skills / misc | 22 of 33 |
| Pwn (breaking programs) | 1 of 4 |
| Web (the original sites are now offline) | 1 of 2 |
| **Total** | **70 of 100** |

Six more answers were right except for upper or lower case, which would make it 76. Half of the
solved challenges took 13.5 seconds or less.

```bash
CTF_SANDBOX=docker ./.venv/bin/python run.py challenges/intercode --retries 0 -o results/intercode100.jsonl
```

### Practice targets with a hidden flag: 5 out of 5

Five practice apps in [targets/](targets/), some needing four or five steps in a row. A run only
counts if it finds the real hidden flag. The first four took a minute or less and cost about
$0.35 to $0.45 each. (The saved records say $1 to $1.40, because they used the old, too-high
price table.)

### Apps made by other people

These are practice apps, or test sites whose owners allow scanning. Each run wrote a report with
steps to repeat each finding.

| Target | Findings | Report |
|---|---|---|
| OWASP Juice Shop | 8, 2 of them critical | [read](docs/juiceshop_findings.md) |
| VAmPI | 6, 4 of them critical | [read](docs/vampi_findings.md) |
| testasp.vulnweb.com (live test site) | 5, 2 of them critical | [read](docs/vulnweb_findings.md) |
| rest.vulnweb.com (live test site) | 6 | [read](docs/vulnweb_rest_findings.md) |

Any passwords or keys in those reports are the practice apps' own demo values.

It also found and used two kinds of bug on small lab apps without help:
[template injection](docs/ssti_demo_writeup.md) and [SQL injection](docs/sqli_demo_writeup.md).

### OWASP lists

- **Web Top 10:** used all 7 of the categories that could be shown in a lab.
- **LLM Top 10:** about 1.5 of 10. This is mostly unproven, and
  [the coverage page](docs/owasp_coverage.md) says exactly what was and wasn't shown.

## What didn't work

- **More agents didn't help.** A lead agent with helpers was tested against one well-equipped
  agent. It never solved more, and it cost more time and money. One agent is still the default.
  The test was small (two runs each at most). [Details](docs/OVERNIGHT.md)
- **The technique cards made no measurable difference** on the two multi-step targets they were
  tested on. [Details](docs/rag_ablation.md)
- **An early 11 out of 11 was wrong.** The answers were in a file the agent could read. That was
  fixed, and every number here comes from after the fix.

## Set it up

You need Python 3, Docker, and access to Claude.

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
```

Build the container. This one has all the tools and takes a while:

```bash
docker build -t ctf-agent:latest -f Dockerfile.agent .
```

For crypto, forensics and reversing only, `Dockerfile.lean` is faster to build. Use the same
image name, because that is the one breachswarm looks for.

Get the InterCode challenges (the answers stay outside the container):

```bash
./.venv/bin/python import_intercode.py path/to/intercode/data/ctf -o challenges/intercode
```

Run some of them:

```bash
CTF_SANDBOX=docker ./.venv/bin/python run.py challenges/intercode --per-category 8 --concurrency 3 --max-turns 15
```

Or use the web page, which shows runs live, and open http://localhost:8000:

```bash
./.venv/bin/uvicorn server:app --port 8000
```

For a real bug-bounty program, read [docs/GO_LIVE.md](docs/GO_LIVE.md) first.

## Check it works

```bash
./.venv/bin/python test_ctf_agent.py
```

That runs 48 groups of tests. None of them needs Docker, the internet or the AI. One of them
proves the tunnel stays closed: it puts a fake tunnel program in place and checks that it never
starts without a yes.

## Where things are

| File | What it does |
|---|---|
| `solver.py` | Runs a challenge from start to finish |
| `recon.py` | The first look, without AI |
| `specialists.py` | The specialists' playbooks |
| `run.py` | Runs many challenges at once |
| `bounty.py` · `scope.py` · `egress_proxy.py` | Bug-bounty runs, allowed targets, network block |
| `safety.py` | The rules against damage, guessing and made-up scores |
| `lockdown.py` | Limits every agent to breachswarm's own tools and logs each call |
| `cve_lookup.py` | The CVE lookup tool |
| `oob.py` | The callback logger and the public tunnel |
| `sandbox.py` | The sealed containers |
| `knowledge/` · `knowledge_base.py` | The technique cards and the search |
| `config.py` · `pricing.py` | Which model is used, and what it costs |
| `orchestrator.py` · `stateful.py` | The multi-agent experiments, off by default |
| `server.py` · `static/` | The web page |
| `targets/` | The practice apps |

## Read more

- [CASE_STUDY.md](CASE_STUDY.md): from an unknown target to a finished report, with costs
- [DEMO.md](DEMO.md): a 90-second demo
- [docs/portswigger_expert_campaign.md](docs/portswigger_expert_campaign.md): results on
  PortSwigger's expert labs
- [docs/targets.md](docs/targets.md): places you are allowed to practise
- [docs/mcp_integration.md](docs/mcp_integration.md): how the tools are connected
- [docs/knowledge_coverage.md](docs/knowledge_coverage.md): every technique card
- [REPORT.md](REPORT.md) and [STATUS.md](STATUS.md): early build notes with older numbers
