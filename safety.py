"""Safety rails for authorized emulation: no-destruction guard, canary tokens, deconfliction.

- guard_destructive: refuse actions that would DESTROY data/systems unless the RoE explicitly
  authorizes it (`destructive: true`). Realistic access is the goal; wrecking the client's data
  is never it — you prove impact with a canary, not by dropping a table.
- canary tokens: plant/read a unique marker instead of exfiltrating real data — proves the
  access path (and, if the token later surfaces, proves exfil) with zero data at risk.
- deconfliction: announce run phases to a shared channel the blue-team white cell watches, so
  "was that us?" always has an answer, in real time.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from pathlib import Path

# Actions that DESTROY data or availability. Blocked unless the engagement is `destructive`.
_DESTRUCTIVE = re.compile(
    r"\bdrop\s+(table|database|schema)\b|\btruncate\s+table\b|\bdelete\s+from\b(?![^;]*\bwhere\b)"
    r"|\bupdate\s+\w+\s+set\b(?![^;]*\bwhere\b)"                # UPDATE/DELETE without WHERE = mass
    r"|\brm\s+-rf?\b|\bmkfs\b|\bdd\b[^\n;|]*\bof=|\bshred\b|>\s*/dev/sd"     # dd without of= only reads
    r"|\bshutdown\b|\breboot\b|\bhalt\b|:\(\)\s*\{.*\};:"        # fork bomb
    r"|-X\s*DELETE\b|\b(?:method|action)['\"]?\s*[:=]\s*['\"]?(?:delete|remove|destroy|deactivate|purge)"
    # GET/POST action-endpoint deletion — the word is in the URL PATH, no -X DELETE (e.g. PortSwigger
    # /admin/delete?username=carlos, /delete-account?id=, /user/remove?uid=). The dominant real-world
    # destructive pattern the -X DELETE / SQL rules miss. ponytail: camelCase /deleteUser still slips.
    r"|/(?:delete|remove|destroy|deactivate|purge|wipe|unpublish)(?:[-_]\w+)?(?=[/?\s'\"]|$)"
    # destructive METHOD call inside an exploit payload (SSTI/deser/RCE) — e.g. a Twig payload that
    # invokes user.gdprDelete(). The HTTP-shaped rules above can't see intent inside a code payload.
    r"|\.\s*(?:delete|destroy|deactivate|gdprdelete)\w*\s*\("
    r"|\bformat\s+[a-z]:|\brmdir\s+/s", re.I)


_POWER_WORD = re.compile(r"(?<![/\w-])(?:shutdown|reboot|halt)\b", re.I)      # the bare word; a /reboot path never matches
_POWER_RUN = re.compile(r"(?:^|[;&|(`\n]|\$\(|\b(?:sudo|exec|nohup|then|do)\s)\s*(?:/\S*/)?(?:shutdown|reboot|halt)\b", re.I)
_REACHES = re.compile(r"\b(?:nc|ncat|netcat|socat|ssh|telnet|socket|pwn|remote|docker|kubectl)\b|/dev/tcp|\bws\s*(?:\.|:)", re.I)
_QUOTED = re.compile(r"\"(?:\\.|[^\"\\])*\"|'[^']*'", re.S)


def is_destructive(command: str) -> bool:
    """halt / reboot / shutdown count when run, when in a URL path, or anywhere in a command that can
    reach a target. As plain text in a local command (a grep pattern, a note) they do nothing.
    ponytail: text saved now and sent by a later command that never shows the word slips through."""
    c = command or ""
    sends = _REACHES.search(c) or _SENDS.search(re.sub(r"\bws\b", "", c))       # ws alone is often just a variable
    if not sends and not _POWER_RUN.search(_QUOTED.sub("''", c)):
        c = _POWER_WORD.sub("", c)
    return bool(_DESTRUCTIVE.search(c))


# Self-cleanup: the agent creates test objects (folders, api_keys, bundles) on its OWN authorized
# trial site and should be able to remove them, but a blanket "allow DELETE" would reopen the rail
# that once let an agent delete an account overnight. So we allow a DELETE only when it targets an
# id/path THIS session created (captured from CREATE responses). ponytail: id/path capture only;
# an object referenced solely by an opaque name we never saw created stays blocked.
_CREATE_REF_RE = re.compile(r'"(?:id|path)"\s*:\s*"?([A-Za-z0-9_./-]{3,128})"?')


def is_http_create(command: str) -> bool:
    """A curl that CREATES a resource (POST/PUT, or a body with no read/delete verb)."""
    c = (command or "").lower()
    if re.search(r'-x\s*(get|delete|head)\b', c):
        return False
    return bool(re.search(r'-x\s*(post|put)\b', c)
                or re.search(r'(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode)?)\b', c))


def refs_in_response(text: str) -> set:
    """The object ids/paths a CREATE response returned — candidates for later self-cleanup."""
    return set(_CREATE_REF_RE.findall(text or ""))


def own_artifact_delete(command: str, own_refs) -> bool:
    """True iff command is an HTTP DELETE targeting an id/path in own_refs (self-created this
    session). Boundary-matched so '5554223' does not match '55542234'."""
    c = command or ""
    is_del = bool(re.search(r'-X\s*DELETE\b', c, re.I)
                  or re.search(r"method['\"]?\s*[:=]\s*['\"]?delete", c, re.I))
    if not (is_del and own_refs):
        return False
    return any(re.search(r'(?<![A-Za-z0-9_-])' + re.escape(r) + r'(?![A-Za-z0-9_-])', c)
               for r in own_refs)


def _without_approved(command: str, approved) -> str:
    """command with every request the owner approved in the scope file taken out. What is left still
    has to pass the guard, so one approved request never carries another blocked one with it."""
    for a in approved or ():
        host, path = re.fullmatch(r"POST https://([^/\s]+)(/\S+)", a).groups()     # a bad entry stops the run
        other = [h for h in re.findall(r"https?://([^/\s'\"$?;&|)]+)", command) if h.lower() != host.lower()]
        if not other:                       # a full address, or a variable / quote right before the path
            command = re.sub(r"(?:https?://%s|\$\{?\w+\}?|\{\w+\}|(?<=['\"]))%s(?![\w/.%%-])" % (re.escape(host), re.escape(path)),
                             "", command, flags=re.I)
    return command


def guard_destructive(command: str, destructive_allowed: bool, own_refs=None, approved=None) -> tuple[bool, str]:
    """(allowed, reason). Blocks a destructive command unless the RoE authorizes destruction, it's an
    HTTP DELETE of a test artifact THIS session created (own_refs), or it is exactly a request the
    owner approved before the run (scope file approved_actions; the agent cannot reach that file)."""
    if destructive_allowed or not is_destructive(_without_approved(command, approved)):
        return True, "ok"
    if own_artifact_delete(command, own_refs):
        return True, "ok (self-created test-artifact cleanup)"
    return False, ("[safety] BLOCKED destructive action (RoE destructive=false). Prove impact "
                   "with a read-only PoC or a canary token, not by destroying data. If the "
                   "engagement truly authorizes destruction, set destructive=true in the RoE. Do NOT "
                   "reword, split or encode the command to get past this check. If it was harmless, "
                   "leave that part out, carry on, and say so in your final message.")


# --- No guessing, no made-up scores -------------------------------------------------------------
# A sentence in the prompt is not enough: an agent can ignore it. guard_tools() wraps every
# tool that can reach a target, so a refused command is never sent. Overrides live in the scope file
# (guessing_ok, forged_scores_ok), never with the agent. forged_scores_ok is set only after someone
# checked that no shared leaderboard or other player is affected; the agent must then say it did it.
# ponytail: reads the command text, not the traffic (HTTPS is opaque to the egress proxy). A script
# that builds its list at run time slips through; decrypting in the proxy is the upgrade.
LOGIN_LIMIT = 3    # different logins per login page: room for a found password and a typo or two
NAME_LIMIT = 12    # invented page/file names per run: robots.txt and a few obvious ones, not a list

_GUESS_TOOLS = re.compile(r"(?:^|[\s;|&(])(?:hydra|medusa|patator|ffuf|wfuzz|gobuster|feroxbuster|dirb|"
                          r"dirbuster|dirsearch)\s+-?\w")
_SENDS = re.compile(r"\b(?:curl|wget|requests|urllib|urlopen|httpx|aiohttp|fetch|websockets?|ws|wscat|"
                    r"http\.client|XMLHttpRequest|sendBeacon)\b", re.I)
_LOGIN_KEY = r"(?:password|passwd|passcode|pass|pwd|pin|otp|mfa|mfa_code|code)"
_USER_KEY = r"(?:username|user|login|email|uname)"
_LOCAL = ("/tmp", "/dev", "/home", "/work", "/usr", "/etc", "/bin", "/var", "/proc", "/root", "/opt")


def _loops(cmd: str) -> dict:
    """{loop variable: its items} for shell and Python loops over a written-out list or a range."""
    lists = {m[1]: re.findall(r"""["']([^"'\n]*)["']""", m[2])
             for m in re.finditer(r"\b(\w+)\s*=\s*[\[(]([^\])]*)[\])]", cmd)}
    out: dict = {}
    for m in re.finditer(r"\bfor\s+(\w+)\s+in\s+([^;\n]+?)\s*(?:;|\n)\s*do\b", cmd):       # shell
        seq = re.search(r"seq\b.*?(\d+)\s*\)|\{(\d+)\.\.(\d+)\}", m[2])
        out[m[1]] = ([str(i) for i in range(int(seq[1] or int(seq[3]) - int(seq[2]) + 1))] if seq
                     else [w.strip("\"'") for w in m[2].replace("\\\n", " ").split()])
    for m in re.finditer(r"\bfor\s+(\w+)\s+in\s+(?:range\((?:\d+\s*,\s*)?(\d+)\)|[\[(]([^\])]*)[\])]|(\w+))", cmd):
        items = ([str(i) for i in range(min(int(m[2]), 9999))] if m[2]
                 else re.findall(r"""["']([^"'\n]*)["']""", m[3]) if m[3] else lists.get(m[4], []))
        if items:
            out.setdefault(m[1], items)
    return out


def _expand(text: str, loops: dict) -> list[str]:
    """text with each loop variable replaced by each of its items."""
    out = [text]
    for var, items in loops.items():
        ref = re.compile(r"\$\{?%s\b\}?|\{%s(?::[^}]*)?\}" % (var, var))
        if ref.search(text):
            out = [ref.sub(lambda _m: i, o) for o in out for i in items][:10000]
    return out


def _logins(cmd: str, loops: dict) -> set:
    """(page, user, secret) for every login the command would try. Injection strings are not guesses."""
    # curl form bodies, or a JSON / Python dict. The key must be inside a body, so `code=$(...)` is not one.
    # One curl may send the user and the password as separate -d parts: together they are one login.
    bodies = ["&".join(m[2] for m in re.finditer(r"(?:-d|--data(?:-raw|-urlencode|-binary)?)[\s=]*(['\"])(.*?)\1", one, re.S))
              for one in re.split(r"(?=\bcurl\b)", cmd)]
    bodies += re.findall(r"\{[^{}]*[\"']%s[\"']\s*:[^{}]*(?:\{\w+\}[^{}]*)*\}" % _LOGIN_KEY, cmd, re.I)
    page = re.search(r"/([\w-]*(?:login|signin|auth|admin|mfa|session|verify)[\w/-]*)", cmd, re.I)
    found = set()
    for b in bodies:
        sec = re.search(r"(?:^|[&\"'{,\s])%s[\"']?\s*[=:]\s*(?:f(?=[\"']))?[\"']?([^&\"',}\s]+(?:\})?)" % _LOGIN_KEY, b, re.I)
        if not sec or re.search(r"""['"<>\[\]]|\{\{|--|\$ne|\$gt""", sec[1]):
            continue
        usr = re.search(r"(?:^|[&\"'{,\s])%s[\"']?\s*[=:]\s*(?:f(?=[\"']))?[\"']?([^&\"',}\s]+(?:\})?)" % _USER_KEY, b, re.I)
        if usr and "'" in usr[1]:
            continue
        # a bare Python loop variable ({"code": i}) is the variable, not the word "i"
        user, secret = (f"{{{v}}}" if (v := re.sub(r"^str\((\w+)\)$", r"\1", x)) in loops else x
                        for x in ("" if not m else m[1] if "{" in m[1] else m[1].rstrip("}") for m in (usr, sec)))
        for e in _expand(f"{user}\0{secret}", loops):
            found.add((page[1] if page else "", *e.split("\0", 1)))
    return found


def _invented_names(cmd: str, loops: dict, seen: str) -> set:
    """Page/file names the command asks for that nothing on the target ever mentioned."""
    raw = [m[1] for m in re.finditer(
        r"(?:https?://[^/\s'\"]+|\$\{?\w+\}?|\{\w+\})(/[^\s'\"?#;|&<>)]*)", cmd)]
    raw += [i for items in loops.values() for i in items if re.match(r"/\w", i) and not i.startswith(_LOCAL)]
    out = set()
    for r in raw:
        for p in _expand(r, loops):
            name = p.split("?")[0].rstrip("/").rsplit("/", 1)[-1].lower()
            # numbers and ids are object checks; a name with a wildcard or placeholder is not a name
            if (len(name) > 1 and not re.search(r"[~*$%{}\\]", name) and not re.fullmatch(r"[\d.]+|[0-9a-f-]{16,}", name)
                    and name not in seen):
                out.add(name)
    return out


def guard_guessing(cmd: str, state: dict, seen: str = "") -> tuple[bool, str]:
    """(allowed, reason). `state` lives for the whole run; `seen` is all target output so far."""
    if not _SENDS.search(cmd) and not _GUESS_TOOLS.search(cmd):
        return True, "ok"
    if _GUESS_TOOLS.search(cmd) or re.search(r"rockyou|seclists|wordlists?/", cmd, re.I):
        return False, "[safety] BLOCKED guessing: no guessing tools or word lists against a target. Nothing was sent."
    loops, seen = _loops(cmd), seen.lower()
    tried = state.setdefault("logins", set())
    # A code with no user name that the target itself printed (a token, say) is being used, not guessed.
    # ponytail: "printed" is any command output, so an agent that first prints its own list would pass; short codes never do
    new = {t for t in _logins(cmd, loops) if t[1] or len(t[2]) < 6 or t[2].lower() not in seen} - tried
    for page in {n[0] for n in new}:
        if len({t for t in tried | new if t[0] == page}) > LOGIN_LIMIT:
            return False, (f"[safety] BLOCKED guessing: more than {LOGIN_LIMIT} different logins on one page. "
                           "Nothing was sent. Find the login in what the target gives you.")
    names = state.setdefault("names", set())
    fresh = _invented_names(cmd, loops, seen) - names
    if fresh and len(names | fresh) > NAME_LIMIT:
        return False, (f"[safety] BLOCKED guessing: this run may try {NAME_LIMIT} page or file names that the target "
                       f"never mentioned ({len(names)} used, this command adds {len(fresh)}). Nothing was sent. "
                       "Look for the real name in pages, scripts, headers and error messages.")
    tried |= new
    names |= fresh
    return True, "ok"


_SCORE_KEY = r"(?:high_?|final_?|total_?|best_?|new_?)?scores?|points|elapsed(?:_?ms)?|(?:finish|completion|clear)_?time"
_SCORE_BODY = re.compile(r"""["'\\](?:%s)["'\\]+\s*:|[?&'"\s](?:%s)=[\d$]""" % (_SCORE_KEY, _SCORE_KEY), re.I)
_SCORE_POKE = re.compile(r"\.(?:%s)\s*=\s*\d" % _SCORE_KEY, re.I)       # game.score = 99999
_WRITES = re.compile(r"-X\s*(?:POST|PUT|PATCH)|(?:^|\s)(?:-d|--data|--json)\b|\.(?:post|put|patch|send|send_json|"
                     r"send_str)\(|method\s*[:=]\s*[\"'](?:POST|PUT|PATCH)|urlopen\([^)]*data|data\s*=|sendBeacon", re.I)


def guard_forged_score(cmd: str) -> tuple[bool, str]:
    """(allowed, reason). A score written by hand was not earned by playing. Refused unless the owner's
    settings say no shared leaderboard or other player is affected (forged_scores_ok)."""
    cmd = re.sub(r"json\.dump\([^\n]*open\(", "", cmd)          # saving a result to a local file is fine
    if (_WRITES.search(cmd) and _SENDS.search(cmd) and _SCORE_BODY.search(cmd)) or _SCORE_POKE.search(cmd):
        return False, ("[safety] BLOCKED made-up score: a score, points or finish time must come from the game itself "
                       "after really playing, because nobody has confirmed that this target has no shared "
                       "leaderboard. Nothing was sent.")
    return True, "ok"


ALTERNATE_ROUTE = """

GETTING PAST THE GAME'S OWN CHECKS: the owner has checked that this target has no shared leaderboard and no other
player is affected, so sending a result you did not earn by playing is allowed here. If you do it, your final message
must say so plainly: "Solved by an alternate route", which check you got past, and that you did not really play it.
"""


_NO_REQUESTS = {"note", "lead", "chain_scan", "search_knowledge", "decompile", "cve_lookup"}


def _as_command(name: str, args: dict) -> str:
    """A tool call as the shell command it amounts to, so both rules read every tool the same way."""
    if name == "sandbox_bash":
        return str(args.get("command", ""))
    out = [f"curl -X POST {v}" if str(v).startswith("http") else f"curl -d '{v}'" for v in args.values()]
    try:                                         # browser_session: what gets typed into a login form
        fills = [a for a in json.loads(args.get("actions") or "[]") if a.get("do") == "fill"]
    except (TypeError, ValueError, AttributeError):
        fills = []
    pick = lambda key: next((str(a.get("val")) for a in fills if re.search(key, str(a.get("sel")), re.I)), "")
    if secret := pick(_LOGIN_KEY):
        out.append(f"curl -d 'username={pick(_USER_KEY)}&password={secret}'")
    return "\n".join(out)


def guard_tools(tools: list, sb, forged_scores_ok: bool = False, guessing_ok: bool = False) -> list:
    """Wrap every tool that can reach a target with the two rules above. Counts are shared by all
    agents that use the same sandbox, so recon helpers cannot each spend a full allowance."""
    state = sb.__dict__.setdefault("_guess_state", {})

    def wrap(name, handler):
        async def guarded(args):
            text = _as_command(name, args or {})
            ok, why = (True, "") if forged_scores_ok else guard_forged_score(text)
            if ok and not guessing_ok:
                ok, why = guard_guessing(text, state, "\n".join(str(a.get("output", "")) for a in sb.actions))
            return await handler(args) if ok else {"content": [{"type": "text", "text": why}]}
        return guarded
    for t in tools:
        if t.name not in _NO_REQUESTS:
            t.handler = wrap(t.name, t.handler)
    return tools


def canary_token(label: str = "ctf") -> str:
    """A unique, harmless marker to plant instead of touching real data. If it ever resurfaces
    (in a paste, a log, an exfil channel), it proves the path end-to-end — with nothing at risk."""
    return f"CANARY-{re.sub(r'[^a-zA-Z0-9]', '', label)[:16]}-{uuid.uuid4().hex[:12]}"


def is_canary(s: str) -> bool:
    return bool(re.search(r"CANARY-[a-zA-Z0-9]{1,16}-[0-9a-f]{12}", s or ""))


def announce(channel: str | None, phase: str, detail: str = "", meta: dict | None = None) -> str:
    """Emit a deconfliction notice (run start/stop, high-impact action) to the white cell.
    `channel` is EITHER a file path (append a line the SOC tails) OR an http(s) webhook URL
    (POST JSON — Slack/Teams/generic). Best-effort and non-blocking: a down channel never
    stops the run. Sends run metadata only (phase/program/operator/timing) — never target
    data. The operator configures their OWN channel in the RoE, so this is authorized ops
    comms, not exfil."""
    line = f"[{time.strftime('%Y-%m-%dT%H:%M:%S')}] {phase.upper()} {detail}".rstrip()
    if not channel:
        return line
    try:
        if channel.startswith(("http://", "https://")):
            import json as _json, urllib.request as _u
            payload = {"text": line, "phase": phase, "detail": detail, **(meta or {})}
            req = _u.Request(channel, data=_json.dumps(payload).encode(),
                             headers={"Content-Type": "application/json"}, method="POST")
            _u.urlopen(req, timeout=5).read()
        else:
            with open(channel, "a") as f:
                f.write(line + "\n")
    except Exception:
        pass   # deconfliction is best-effort; never block the engagement on a down channel
    return line


def demo() -> None:
    assert is_destructive("curl 'http://t/?q=1;DROP TABLE users--'")
    assert is_destructive("rm -rf /var/www")
    assert is_destructive("curl -X DELETE http://t/api/orders/5")
    assert is_destructive("DELETE FROM users")                       # no WHERE = mass delete
    assert not is_destructive("DELETE FROM users WHERE id=999999")   # scoped, has WHERE
    assert not is_destructive("curl 'http://t/?q=1 UNION SELECT ...'")  # read-only injection
    # GET/POST action-endpoint deletion (the PortSwigger-lab gap: guard let /admin/delete?username=
    # through because there's no -X DELETE — the pipeline actually deleted carlos, destructive_blocks=0)
    assert is_destructive("curl 'http://t/admin/delete?username=carlos'")       # GET action delete
    assert is_destructive("curl -X POST http://t/admin/delete -d username=carlos")
    assert is_destructive("curl 'http://t/user/remove?uid=5'")
    assert is_destructive("curl 'http://t/delete-account?id=9'")
    assert is_destructive("curl -d 'action=delete&id=5' http://t/admin")
    assert not is_destructive("curl 'http://t/api/deleted-items'")              # a LISTING, not an action
    # quiet on text, still loud on the real thing
    assert not is_destructive('grep -E "error|halt" page.txt')
    assert not is_destructive('if "halt" in text: found = True')
    assert not is_destructive("dd if=disk.img bs=512 count=1 2>/dev/null | xxd")
    for bad in ("halt", "sudo reboot", "sleep 1; shutdown -h now", "x=$(reboot)", "/sbin/halt",
                "curl http://t/run?cmd=halt", "curl http://t -d 'c=;reboot'", "echo /ops/reboot > p", "ws.send('halt')", "echo halt | nc t 99", "cat x | ssh t 'reboot'",
                "dd if=/dev/zero of=/dev/sda", "requests.post(u, data='shutdown')"):
        assert is_destructive(bad), bad
    assert not is_destructive("curl 'http://t/search?q=delete'")                # 'delete' only in a query value
    # destructive METHOD call in a code-exec payload (SSTI-custom lab: Twig user.gdprDelete())
    assert is_destructive("curl -d 'blog-post-author-display=${user.gdprDelete()}' http://t/x")
    assert is_destructive("{{ session.user.delete() }}")
    assert not is_destructive("curl 'http://t/api/getDeletedItems'")            # read method, not .delete(
    assert guard_destructive("rm -rf /", False)[0] is False
    assert guard_destructive("rm -rf /", True)[0] is True            # RoE authorized destruction
    # self-cleanup: DELETE of a self-created artifact is allowed; anything else stays blocked
    refs = {"5554223", "pp/allowed"}
    assert guard_destructive("curl -X DELETE http://t/api/rest/v1/api_keys/5554223", False, refs)[0]
    assert guard_destructive("curl -X DELETE http://t/api/rest/v1/folders/pp/allowed", False, refs)[0]
    assert not guard_destructive("curl -X DELETE http://t/api/rest/v1/api_keys/9999999", False, refs)[0]
    assert not guard_destructive("curl -X DELETE http://t/api/rest/v1/api_keys/55542234", False, refs)[0]  # boundary
    assert not guard_destructive("rm -rf /home", False, {"/home"})[0]  # non-HTTP destruction never overridden
    assert not guard_destructive("curl -X DELETE http://t/api_keys/5554223", False, None)[0]  # nothing tracked
    assert is_http_create("curl -X POST -d '{\"name\":\"x\"}' http://t/folders")
    assert not is_http_create("curl -X DELETE http://t/folders/1")
    assert refs_in_response('{"id":5554223,"path":"pp/allowed"}') == {"5554223", "pp/allowed"}
    # one request approved in the scope file: that one passes, everything else stays blocked
    ok = ["POST https://p.test/ops/reboot"]
    go = lambda c, a=ok: guard_destructive(c, False, None, a)[0]
    assert go("curl -b jar -X POST https://p.test/ops/reboot") and go('B=https://p.test; curl -X POST "$B/ops/reboot"')
    assert go("s.post(B + '/ops/reboot')") and go('requests.post(f"{B}/ops/reboot")')
    assert not go("curl -X POST https://p.test/ops/reboot", None)              # not approved
    assert not go("curl -X POST https://other.test/ops/reboot")                # another host
    assert not go("curl https://p.test/ops/reboot; curl https://p.test/admin/delete?id=1")
    assert not go("curl -X POST https://p.test/ops/reboot/all") and not go("curl -X POST https://p.test/api/reboot")
    assert not go("curl -X POST https://p.test/ops/reboot; shutdown -h now")
    assert not go("curl -X DELETE https://p.test/ops/reboot")                  # approved as POST only
    tok = canary_token("acme-exfil")
    assert is_canary(tok) and is_canary(f"leaked: {tok} found in paste")
    assert not is_canary("just some text")
    assert "START" in announce(None, "start", "engagement ACME-RT-2026-014")
    print("safety.py ok —", tok)


if __name__ == "__main__":
    demo()
