---
name: lesson
description: Write a personal learning note about a code change in this project. Use after changing code under spy/, when the Stop hook asks for a lesson, or when the user asks to have a change explained as a lesson.
---

# Write a lesson about a change

A lesson explains one real change to someone who is learning to program. The
reader knows variables, functions, `if` statements and loops. Explain everything
else the first time it appears.

The model to follow is
[`docs/learn/single-instance-lock.md`](../../../docs/learn/single-instance-lock.md):
its tone, its order and its habit of explaining *why* before *how*.

## Before writing

1. **Check that lessons are ignored by git.** Read `.gitignore`. If no line is
   `docs/lessons/`, add one first. Lessons are personal: never commit them and
   never use `git add -f` on them.
2. Read the change itself (`git diff`, plus untracked files) and the tests that
   cover it. Write about what the code does now, not what was planned.
3. Find the requirement ID in `docs/sdlc/requirements-srs.md`. If none fits, say
   "No requirement ID". Do not invent one.
4. Write the lesson **after** the last code edit. The Stop hook compares file
   times, so a lesson older than the code does not count.

## Where to save it

`docs/lessons/YYYY-MM-DD-<slug>.md`, with today's date and a short slug of
lowercase words joined by hyphens, for example
`docs/lessons/2026-11-30-single-instance-lock.md`. If a lesson with the same
date and slug exists, update it.

Links from a lesson to source files start with `../../`.

## Sections

Use all nine, in this order. Scale each to the size of the change: for a few
lines of code, a sentence or two per section is enough. If a section has nothing
to say, say so in one line instead of padding it.

1. **The problem and requirement ID.** What went wrong or was missing, and why
   it matters to the person running spy.
2. **Rejected alternatives and why they fail.** The obvious solutions, and the
   concrete case that breaks each. Only alternatives that are real options.
3. **Visual flow.** One short Mermaid diagram, about ten nodes at most.
4. **Code walkthrough: how and why.** Quote the real code, piece by piece. Give
   a practical analogy where it makes an idea easier to hold.
5. **Tests and what they prove.** A table: test name, what it proves.
6. **Explicit limits.** What the change does not do, and what was not checked.
7. **Try it yourself.** One to three PowerShell commands, each in its own
   `powershell` block, run from the project folder. Say what to expect.
8. **Check your understanding.** Two to four questions, then their answers.
9. **Glossary.** A table: word, meaning.

## Accuracy rules

- Every quoted code line, file name and test name must exist in the repository.
  Check before finishing.
- Run each command in section 7 before including it. If one was not run, say so
  next to it.
- Commands must not arm spy, send email, erase the queue or change anything in
  the real data folder (`%APPDATA%\spy\`). Use temporary files, and say how to
  remove them.
- State only what was observed. "Tested on Windows" needs a run on Windows.
- Never put passwords, email addresses, configuration values or log contents in
  a lesson.
