# Project Standard

This document captures the quality bar, repository expectations, documentation style, security baseline, and release readiness standard established for this project. Use it as the default standard for future projects that should feel equally polished, public-ready, and operationally disciplined.

## 1. Product Standard

Every project should be presented as a standalone product, not as a task submission, prototype dump, or internal exercise.

Required characteristics:

- clear product identity and purpose
- strong project framing from the first paragraph
- local or production operating model stated explicitly
- feature set described as workflows, not just components
- public-facing repo quality from day one

The project should feel like:

- something a reviewer can understand in a few minutes
- something another engineer can run without tribal knowledge
- something safe to publish publicly without local leakage

## 2. README Standard

The README must be high quality and act as the project's landing page.

### Required qualities

- written as polished public documentation
- optimized for fast comprehension
- complete enough to explain the whole system
- aligned with the actual implementation
- free of internal task naming or external organizational leftovers

### Required structure

Every serious project README should include most or all of the following:

- project title
- strong opening summary
- why the project exists
- key capabilities
- high-level architecture
- runtime or request flow
- page-by-page or interface-by-interface walkthrough
- storage model and generated artifacts
- API overview if APIs exist
- setup and run instructions
- operational environment variables
- typical usage workflow
- repository hygiene / generated data rules
- security and safety notes
- explicit statement of what the project is not

### README tone

- neutral and precise
- not marketing fluff
- not underexplained
- not a handoff note
- not a changelog

### README quality checks

Before considering the README done:

- every page described must exist
- every route mentioned must exist
- every feature claimed must work
- setup instructions must be runnable
- public-facing wording must be clean and generic

## 3. Repository Hygiene Standard

Public repositories must contain code, docs, config, and intentional placeholders only.

Never publish:

- local runtime state
- logs
- uploaded files
- generated reports
- snapshots
- bundles
- exports
- caches
- machine-specific artifacts
- virtual environments

### Required hygiene controls

- `.gitignore` that blocks all local/runtime artifacts
- `.dockerignore` that blocks local/runtime artifacts from build context
- placeholder-only directories where runtime folders must exist
- removal of accidental generated files before commit

### Public repo rule

The default rule is:

`public repo = code only`

Anything produced at runtime must be excluded unless it is a deliberate built-in sample or checked-in fixture.

## 4. Security Standard

Every project should get at least a first-pass hardening review before publication.

### Minimum baseline

- clear secret handling policy
- no unsafe defaults hidden behind convenience
- upload validation where uploads exist
- path traversal protection where file access exists
- localhost-only assumptions documented if there is no auth
- CSRF protection for state-changing web actions
- basic HTTP security headers for web apps
- explicit runtime isolation expectations
- no accidental commit of local operational data

### Required output

Each project should include either:

- a `SECURITY.md`, or
- a dedicated security section in the README if the project is very small

The output should contain:

- concrete findings
- mitigation summary
- residual risk
- operational guidance

## 5. UX / Interface Standard

Even when the UI is simple, it should feel intentional and complete.

### Required characteristics

- coherent navigation
- pages grouped by workflow
- clear user actions
- clear empty states
- visible status and health indicators
- sharp copywriting in headings and descriptions
- no placeholder wording that sounds unfinished

### Interface documentation rule

If the project has pages, tabs, panels, or workflows, the documentation should explain what each one is for and what the user sees there.

## 6. Engineering Standard

Implementation quality should support the polish level of the repo.

### Required characteristics

- no misleading docs
- clean public naming
- predictable file layout
- explicit operating assumptions
- defaults that make sense locally
- no dead references to removed concepts
- reproducible startup path

### Validation discipline

Before finalizing:

- run the app locally if possible
- verify key routes or commands
- confirm claimed features exist
- confirm the working tree is clean
- confirm only intended files are staged

## 7. Git / Release Standard

Every publishable project should end with a clean git story.

### Required flow

1. finish docs and code
2. validate locally
3. clean generated artifacts
4. check `git status`
5. stage only intentional files
6. commit with a clean message
7. connect the correct remote
8. push only when the repo is truly publishable

### Commit quality

Commits should be:

- intentional
- scoped
- named like real project milestones

Not:

- `fix`
- `changes`
- `task done`

## 8. Definition Of Done

A project is done only when all of the following are true:

- the README reads like a public product page
- the repo contains no accidental local artifacts
- the app or tool actually starts and passes basic smoke validation
- the security baseline has been reviewed and documented
- the git history is clean enough to publish
- the remote repository reflects the intended final state

## 9. Reusable Prompt For Future Projects

Use this as the default brief for future projects when you want the same standard:

```text
Prepare this project as a standalone public-quality repository.

Requirements:
- Treat it as a real product, not a task or demo dump.
- Bring the README to a high standard: strong overview, why it exists, architecture, workflows, interfaces/pages, setup, usage, generated data policy, security notes, and what the project is not.
- Enforce public repo hygiene: code and docs only, no local runtime artifacts, logs, exports, uploads, caches, or machine-specific files.
- Add or refine .gitignore and .dockerignore as needed.
- Review the project for concrete security findings and apply first-pass hardening where appropriate.
- Document the findings and residual risk in SECURITY.md or an equivalent section.
- Verify the app/tool actually works locally and confirm the main routes/commands/features described in the README exist.
- Clean the working tree before commit.
- Stage only intended files, create clean commits, and push only when the repository is genuinely publishable.

Quality bar:
- concise but complete
- polished and public-facing
- technically accurate
- operationally safe
- no leftover internal naming
```

## 10. Preferred Style Summary

This is the style preference established by this project:

- high polish over minimal effort
- documentation that explains the full experience
- strong structure and naming
- public repo cleanliness by default
- concrete security thinking, not checkbox wording
- validation before push
- final output that looks deliberate, stable, and professional
