"""Token-based cost accounting.

The raw per-model TOKEN COUNTS from `ResultMessage.model_usage` are exact. The dollar
figure is those counts x the RATES table below, taken from Anthropic's public pricing page
(https://platform.claude.com/docs/en/about-claude/pricing) on 2026-12-25.

Earlier versions charged every Opus model $15 in / $75 out, three times the real Opus 4.8
price, so `cost_recomputed_usd` in results recorded before that date is too high. The SDK's
own `costUSD` / `cost_sdk_usd` was not affected. Treat that one as the reference; the
recomputed number is a cross-check.

RATES are USD per 1,000,000 tokens. cache_write is the 5-minute price (1-hour writes cost more).
"""
from __future__ import annotations

# First key found in the model name wins, so newer models come before their family's general entry.
RATES = {
    "opus-5-6":   {"in": 4.0,  "out": 20.0, "cache_read": 0.2,  "cache_write": 5.0},
    "opus-5-5":   {"in": 4.0,  "out": 20.0, "cache_read": 0.2,  "cache_write": 5.0},
    "opus":       {"in": 5.0,  "out": 25.0, "cache_read": 0.5,  "cache_write": 6.25},   # Opus 4.5 to 5
    "sonnet-5-6": {"in": 2.0,  "out": 10.0, "cache_read": 0.1,  "cache_write": 2.5},
    "sonnet-5-5": {"in": 2.0,  "out": 10.0, "cache_read": 0.1,  "cache_write": 2.5},
    "sonnet-5":   {"in": 2.0,  "out": 10.0, "cache_read": 0.2,  "cache_write": 2.5},
    "sonnet":     {"in": 3.0,  "out": 15.0, "cache_read": 0.3,  "cache_write": 3.75},   # Sonnet 4.x
    "haiku-5-5":  {"in": 0.1,  "out": 0.5,  "cache_read": 0.01, "cache_write": 0.125},  # prompts up to 100k tokens
    "haiku":      {"in": 1.0,  "out": 5.0,  "cache_read": 0.1,  "cache_write": 1.25},   # Haiku 4.5
    "fable-5-2":  {"in": 8.0,  "out": 40.0, "cache_read": 0.2,  "cache_write": 10.0},
    "fable-5-1":  {"in": 10.0, "out": 50.0, "cache_read": 0.25, "cache_write": 12.5},
    "fable":      {"in": 10.0, "out": 50.0, "cache_read": 1.0,  "cache_write": 12.5},   # Fable 5
}
_DEFAULT = RATES["sonnet"]  # unknown model → assume mid-tier, flagged in breakdown


def _rate_for(model: str) -> dict:
    m = (model or "").lower()
    for key, r in RATES.items():
        if key in m:
            return r
    return _DEFAULT


def cost_of(model: str, inp: int, out: int, cr: int = 0, cw: int = 0) -> float:
    r = _rate_for(model)
    return round((inp * r["in"] + out * r["out"] + cr * r["cache_read"]
                  + cw * r["cache_write"]) / 1_000_000, 6)


def summarize(model_usages: list[dict]) -> dict:
    """Aggregate a run's ResultMessage.model_usage dicts into total tokens, a
    recomputed cost (from RATES), and the SDK's own summed costUSD for cross-check."""
    tok = {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0}
    cost_recomputed, cost_sdk, per_model = 0.0, 0.0, {}
    for mu in model_usages:
        for model, u in (mu or {}).items():
            canon = u.get("canonicalModel", model)
            inp = u.get("inputTokens", 0); out = u.get("outputTokens", 0)
            cr = u.get("cacheReadInputTokens", 0); cw = u.get("cacheCreationInputTokens", 0)
            tok["input"] += inp; tok["output"] += out
            tok["cache_read"] += cr; tok["cache_write"] += cw
            c = cost_of(canon, inp, out, cr, cw)
            cost_recomputed += c
            cost_sdk += u.get("costUSD", 0) or 0
            pm = per_model.setdefault(canon, {"input": 0, "output": 0, "cost": 0.0,
                                              "known_rate": _rate_for(canon) is not _DEFAULT})
            pm["input"] += inp; pm["output"] += out; pm["cost"] = round(pm["cost"] + c, 6)
    return {"tokens": tok,
            "cost_recomputed_usd": round(cost_recomputed, 4),
            "cost_sdk_usd": round(cost_sdk, 4),
            "per_model": per_model}


def demo() -> None:
    assert cost_of("claude-opus-5-6", 1_000_000, 1_000_000) == 24.0      # $4 + $20
    assert cost_of("claude-opus-4-8", 1_000_000, 1_000_000) == 30.0      # $5 + $25
    assert cost_of("claude-opus-5-6", 0, 0, cr=1_000_000) == 0.2
    assert cost_of("claude-sonnet-5", 1_000_000, 0) == 2.0
    assert cost_of("unknown-model", 1_000_000, 0) == 3.0  # falls back to sonnet
    s = summarize([{"claude-opus-4-8": {"inputTokens": 1_000_000, "outputTokens": 0,
                                        "cacheReadInputTokens": 0, "cacheCreationInputTokens": 0,
                                        "costUSD": 5.0, "canonicalModel": "claude-opus-4-8"}}])
    assert s["cost_recomputed_usd"] == 5.0 and s["cost_sdk_usd"] == 5.0
    assert s["tokens"]["input"] == 1_000_000
    print("pricing.py ok")


if __name__ == "__main__":
    demo()
