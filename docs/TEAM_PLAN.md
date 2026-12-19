# Team plan and Git workflow

The course requires a **shared Git repository with commits from every team member throughout the term**. Each member owns some files, so everyone has real work to commit and can answer questions about their own part.

## Roles

| Member | Owns (code) | Report / presentation |
|---|---|---|
| Yousef Waleed (team leader) | `models.py`, `parsers.py` | Report §1 Problem, §2 Design · Slides 1–5 (the story) |
| Ramez Mohamed | `rules.py`, `engine.py`, `honeypot.py` | Report §3 Implementation · Slides 6–8 + **live demo** |
| Amgad Mohamed | `algorithms.py`, `reports.py`, `tests/test_siem.py` | Report §4 Testing, §5 Results · Slides 9–10 |
| Everyone | `main.py`, `README.md` | §6 Limitations, §7 Reflection · questions |

## Setting up the shared repository (once)

Team leader:
```bash
cd mini-siem
git init
git add README.md requirements.txt .gitignore
git commit -m "Project skeleton"
git branch -M main
git remote add origin https://github.com/<leader>/mini-siem.git
git push -u origin main
```
On GitHub: **Settings → Collaborators** → add the other two members.

The others:
```bash
git clone https://github.com/<leader>/mini-siem.git
cd mini-siem
```

## Every time you work

```bash
git pull                              # get your teammates' latest work
# ... edit YOUR files ...
python -m unittest discover -s tests  # check nothing is broken
git add parsers.py
git commit -m "Add web log parser"
git push
```

## Suggested order of commits

1. `models.py` (Yousef)
2. `SSHLogParser` + its tests (Yousef)
3. `merge_sort`, `binary_search` + tests (Amgad)
4. `BruteForceRule`, `AccountCompromiseRule` (Ramez)
5. `WebLogParser` (Yousef)
6. `UserEnumerationRule`, `WebAttackRule`, `BlacklistRule` (Ramez)
7. `SIEMEngine` + `main.py` menu (Ramez + Yousef)
8. `reports.py`: tables, CSV, HTML, charts (Amgad)
9. Benchmark (Amgad)
10. `LiveMonitor` + `honeypot.py` (Ramez)
11. README, report, slides (everyone)

Write commit messages that say what changed, e.g. "Fix brute-force window when events are 5 minutes apart", not "update".
