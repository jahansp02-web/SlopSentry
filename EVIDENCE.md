# Evidence and limits
Reproduce it with `python evaluation/run_eval.py`.

## What we measured
SlopSentry flags a package whose name is one edit away from a popular one. To see how often that wrongly fires on real packages, we checked 300 real PyPI packages ranked 5,001 to 5,300 by recent downloads. These are less common than the 5,000 names the check treats as popular. This is a check of one rule on one sample, so it says nothing about detection accuracy.

| Measure | Result |
|---|---|
| Real packages checked | 300 |
| Name one edit from a popular package | 14 (4.7%) |
| Of those, first released two or more years ago | 14 |

Examples:
- `postgres` is one edit from `postgrest` (about 13 years old)
- `mypy-boto3-emr` is one edit from `mypy-boto3-ecr` (about 7 years old)
- `patch` is one edit from `hatch` (about 11 years old)
- `oslex` is one edit from `mslex` (about 3 years old)
- `number-parser` is one edit from `numbers-parser` (about 6 years old)
- `pysmi` is one edit from `pysmb` (about 11 years old)
- `pystow` is one edit from `pystoi` (about 6 years old)
- `pyocd` is one edit from `pyod` (about 13 years old)

Packages released two or more years ago now show as "Review" instead of "Stop", which lowers false alarms.

## Run conditions
- PyPI registry: ok
- NPM registry: ok
- OSV advisories: FAILED: <urlopen error [Errno -2] Name or service not known>
- Popular-package list: ok
- Local AI (Ollama): FAILED: <urlopen error [Errno 111] Connection refused>

## Limits
- This measures false alarms on real packages. It does not measure how many real malicious or hallucinated packages SlopSentry catches, because we had no verified set of them.
- Only the look-alike rule was measured, not the age, download or advisory checks.
- Treating packages older than two years as lower risk means an old look-alike that is not in OSV would show only as "Review".
- Popularity ranks come from a public list of top PyPI packages and change over time.
- An old package with a normal name can still be malicious. Name and age checks are signals, not proof.
