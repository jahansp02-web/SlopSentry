"""Measures how often the look-alike check wrongly fires on real packages. Run: python evaluation/run_eval.py"""
import json, sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import slopsentry as sl

rows = [sl.norm(r["project"], "pypi") for r in sl.get(sl.TOP)["rows"]]
top, sample = set(rows[:5000]), rows[5000:5300]
pairs = {}
for n in sample:
    m = [p for p in sorted(top) if len(n) > 4 and abs(len(p) - len(n)) < 2 and sl.distance(n, p) == 1]
    if m: pairs[n] = m[0]

def age(n):
    try:
        d = sl.get(f"https://pypi.org/pypi/{n}/json")
        t = min(f["upload_time_iso_8601"] for r in d["releases"].values() for f in r)
        return (datetime.now(timezone.utc) - datetime.fromisoformat(t.replace("Z", "+00:00"))).days
    except Exception:
        return None

with ThreadPoolExecutor(8) as ex: ages = dict(zip(pairs, ex.map(age, pairs)))
old = [n for n, a in ages.items() if a is not None and a >= 730]
env = sl.probe()
pct = round(100 * len(pairs) / len(sample), 1)
(ROOT / "evaluation" / "results.json").write_text(json.dumps({"checked": len(sample), "flagged": len(pairs), "pct": pct, "established": len(old)}, indent=1))
examples = "\n".join("- `%s` is one edit from `%s` (%s)" % (n, p, "about %d years old" % (ages[n] // 365) if ages[n] is not None else "age unknown") for n, p in list(pairs.items())[:8])
conditions = "\n".join(f"- {k}: {v}" for k, v in env.items())
(ROOT / "EVIDENCE.md").write_text(f"""# Evidence and limits
Reproduce it with `python evaluation/run_eval.py`.

## What we measured
SlopSentry flags a package whose name is one edit away from a popular one. To see how often that wrongly fires on real packages, we checked {len(sample)} real PyPI packages ranked 5,001 to 5,300 by recent downloads. These are less common than the 5,000 names the check treats as popular. This is a check of one rule on one sample, so it says nothing about detection accuracy.

| Measure | Result |
|---|---|
| Real packages checked | {len(sample)} |
| Name one edit from a popular package | {len(pairs)} ({pct}%) |
| Of those, first released two or more years ago | {len(old)} |

Examples:
{examples}

Packages released two or more years ago now show as "Review" instead of "Stop", which lowers false alarms.

## Run conditions
{conditions}

## Limits
- This measures false alarms on real packages. It does not measure how many real malicious or hallucinated packages SlopSentry catches, because we had no verified set of them.
- Only the look-alike rule was measured, not the age, download or advisory checks.
- Treating packages older than two years as lower risk means an old look-alike that is not in OSV would show only as "Review".
- Popularity ranks come from a public list of top PyPI packages and change over time.
- An old package with a normal name can still be malicious. Name and age checks are signals, not proof.
""")
print(len(sample), len(pairs), pct, len(old))
