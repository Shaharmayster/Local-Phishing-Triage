# Release Checklist

This checklist is the final pre-publish pass for `Local Phishing Triage`.

Use it before the first public commit or before pushing changes to a remote repository.

## 1. What should be committed

These files and directories are part of the publishable repository surface:

- `app.py`
- `phishing_engine.py`
- `storage.py`
- `phishing_detector.py`
- `sample_pack.py`
- `requirements.txt`
- `README.md`
- `SECURITY.md`
- `PROJECT_STANDARD.md`
- `.gitignore`
- `.dockerignore`
- `instance/.gitkeep`
- `static/`
- `templates/`
- `tests/`
- `email.txt`
- `email_clean.txt`

## 2. What should not be committed

These are local/runtime artifacts and should stay out of version control:

- `venv/`
- `.venv/`
- `__pycache__/`
- `tests/__pycache__/`
- `instance/phishing_detector.db`
- any other `*.db`, `*.sqlite`, `*.wal`, `*.shm`, or journal file
- `Pics/`
- logs, exports, PDFs, or temporary files
- editor metadata such as `.vscode/` and `.idea/`
- local environment files such as `.env`

## 3. Current local-only items present in this workspace

At the time of this checklist, these local artifacts exist and should not be included in a public commit:

- `Pics/`
- `__pycache__/`
- `tests/__pycache__/`
- `instance/phishing_detector.db`
- `venv/`

The ignore rules already cover these paths, but they should still be treated as local-only state.

## 4. Validation checklist

Before publishing, confirm all of the following:

1. The web app starts locally.
2. The CLI runs on `email.txt` and `email_clean.txt`.
3. The test suite passes.
4. `README.md` matches the actual routes, flows, and behavior.
5. `SECURITY.md` reflects the current hardening and residual risk.
6. No runtime database, cache, screenshot, export, or virtual environment files are staged.

## 5. Recommended verification commands

Run these from the project root:

```bash
./venv/bin/python -m unittest discover -s tests
python3 phishing_detector.py email.txt
python3 phishing_detector.py email_clean.txt
python3 app.py
```

If this is the first time the directory is becoming a git repository:

```bash
git init
git status --short
```

Before the first commit, review exactly what is staged:

```bash
git add .
git status --short
git diff --cached --name-only
```

## 6. Expected first commit contents

The first clean commit should contain only source code, templates, static assets, tests, documentation, and intentional sample fixtures.

It should not contain:

- runtime database files
- screenshots from `Pics/`
- `__pycache__`
- the local virtual environment
- generated reports or exports

## 7. Release decision rule

The repository is ready to publish only if:

- tests pass
- the README reads like a public product page
- the security notes are current
- `git status` shows only intentional project files
- no local operational artifacts are staged
