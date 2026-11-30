# How spy makes sure only one copy runs

This is a lesson for someone learning to program. It walks through a small,
real change to this project: a **single-instance lock**. You need to know what
a variable, a function, an `if` statement and a loop are. Everything else is
explained as it comes up.

The code discussed here lives in:

- [`spy/instance.py`](../../spy/instance.py): the lock itself
- [`spy/__main__.py`](../../spy/__main__.py): where the lock is used (`cmd_run`)
- [`spy/logging_setup.py`](../../spy/logging_setup.py): `log_beside_writer`
- [`tests/test_instance.py`](../../tests/test_instance.py): the tests

## 1. The problem

`python -m spy run` starts the **watcher**: a program that stays running, and
sends an email when someone touches the computer while it is armed.

A **program** is the code in your files. A **process** is one running copy of
that code. Nothing stops you from starting the same program twice, which gives
you two processes. Each has its own memory and its own number, the **process
ID** (PID). Neither knows the other exists.

For many programs that is fine. For spy it is not, because both processes use
the same folder on disk, `%APPDATA%\spy\`:

- `state.json` says whether spy is armed. The watcher disarms when it starts,
  so a second copy silently disarms the first one.
- `pending\` holds alerts waiting to be emailed. Two processes picking up,
  changing and deleting the same files can destroy each other's work.

This happened. On 2026-11-30 two copies ran at once, four captured alerts were
set aside as unreadable, and none was sent. The requirement that came out of it
is FR-11: *run at most one agent per user session*.

The general idea behind it: **when two processes share something they both
change, you must decide who is allowed to touch it.** Our decision is the
simplest one possible: only one watcher may exist.

## 2. Ideas that seem to work, and don't

It is worth seeing why the obvious solutions fail. Most of the skill in this
change is in rejecting them.

### Idea A: "If a marker file exists, someone is already running"

```python
# Do not do this.
if marker.exists():
    quit()
marker.write_text("running")
```

There are two bugs.

**Bug 1: a race condition.** The check and the write are two separate steps.
The operating system can pause a process between any two steps and run another
one. Suppose two copies start together:

| Step | Process 1 | Process 2 |
|---|---|---|
| 1 | Does the marker exist? No. | |
| 2 | | Does the marker exist? No. |
| 3 | Writes the marker. | |
| 4 | | Writes the marker. |
| 5 | Runs. | Runs. |

Both run. A **race condition** is a bug where the result depends on the timing
of two things happening at once. These bugs are nasty because the code usually
works, and fails only sometimes.

The cure is an operation that is **atomic**: checking and claiming happen as
one indivisible step that the operating system will not split.

**Bug 2: the stale marker.** If the process crashes, is killed in Task Manager,
or the laptop loses power, nobody deletes the marker. From then on spy refuses
to start, and your security tool is off without you knowing.

### Idea B: "Write the PID in the file and check whether that process is alive"

This fixes the stale marker in most cases. But the race is still there, and
Windows reuses PIDs: after a reboot, the number you saved may belong to an
unrelated program, and spy would wrongly think it is still running.

### Idea C: ask the operating system for a lock

The operating system is the one referee every process must go through. It can
hand out a **lock**: "this belongs to you until you give it back". It gives us
both things we need:

1. Taking the lock is **atomic**. Two processes can ask at the same instant and
   exactly one gets it.
2. The operating system **releases the lock when the process ends**, however it
   ends. There is nothing to clean up after a crash.

Windows offers more than one kind. A **named mutex** is a common choice. This
project uses a **file lock** instead, for three reasons:

- The thing being protected is a folder, so the lock lives in that folder. Two
  watchers using *different* folders (a test and your real spy, for example) do
  not block each other.
- The rest of the code is tested on Windows but kept able to run elsewhere, and
  file locks exist on other systems too.
- It needs only the standard library, in a few lines.

## 3. The code, piece by piece

### 3.1 The explanation at the top

```python
"""Only one watcher may use a spy data folder at a time.

Two watchers share `state.json` and the queue: ...
"""
```

A string at the very top of a file is the module's **docstring**. Notice that
it says *why* the file exists, not what each line does. Code shows what happens;
only a person can record the reason.

### 3.2 Imports and one decision per operating system

```python
if sys.platform == "win32":
    import msvcrt

    def _lock(fd: int) -> None:
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # one byte, don't wait

    def _unlock(fd: int) -> None:
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:  # development and tests elsewhere
    import fcntl

    def _lock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)
```

Windows and Unix-like systems lock files with different functions. `msvcrt`
exists only on Windows and `fcntl` only elsewhere, so importing the wrong one
would crash. Python runs a file from top to bottom, which means an `if` at the
top level can choose which functions get defined. The rest of the module just
calls `_lock` and `_unlock` and never has to ask which system it is on.

The leading underscore in `_lock` is a convention meaning "internal to this
file, do not use it from outside".

`fd` is a **file descriptor**: a small whole number the operating system gives
you when you open a file. It is like a cloakroom ticket. You hand the number
back to say which open file you mean.

`LK_NBLCK` means "non-blocking lock". A **blocking** call waits until it can
succeed. We do not want a second watcher to sit and wait; we want it told "no"
immediately. The `1` is the number of bytes to lock. A Windows file lock covers
a range of bytes, and one byte is enough, because we never care about the
contents. The byte does not even need to exist: the lock file stays empty.

On the other branch, `LOCK_EX` means exclusive (only one holder) and `LOCK_NB`
means non-blocking. The `|` joins them. It is the **bitwise OR**: each option is
a different bit in a number, so combining them sets both bits.

### 3.3 Our own exception

```python
class AlreadyRunning(Exception):
    """Another process holds the lock."""
```

An **exception** is how Python reports that something could not be done. By
making our own type, the caller can write `except AlreadyRunning:` and mean
exactly that, without knowing which Windows error is underneath. The class needs
no code of its own; the docstring is enough of a body.

### 3.4 The class

```python
class InstanceLock:
    def __init__(self, path: Path):
        self.path = path
        self._fd: int | None = None
```

A **class** bundles data with the functions that work on it. This object
remembers two things: which file to lock, and the descriptor while the lock is
held. `int | None` is a **type hint**: "a number, or nothing". `None` means we
do not hold the lock. Python does not enforce hints, but they help readers and
checking tools.

### 3.5 Taking the lock

```python
def acquire(self) -> None:
    self.path.parent.mkdir(parents=True, exist_ok=True)
    # Opening does not truncate or write, so it cannot disturb the holder.
    fd = os.open(self.path, os.O_RDWR | os.O_CREAT)
    try:
        _lock(fd)
    except (PermissionError, BlockingIOError) as e:  # Windows, elsewhere
        os.close(fd)
        raise AlreadyRunning from e
    except OSError:
        os.close(fd)
        raise
    self._fd = fd
```

Line by line:

- `mkdir(parents=True, exist_ok=True)` creates the folder, including missing
  folders above it, and does not complain if it already exists. On a brand new
  computer the folder may not be there yet.
- `os.open(..., os.O_RDWR | os.O_CREAT)` opens the file for reading and writing,
  creating it if needed. We use the low-level `os.open` and not the usual
  `open()` because we want a bare descriptor and no buffering or text handling.
- Opening a file is **not** claiming it. Both processes can open it. The claim
  is `_lock(fd)`, and that is the atomic step.
- If the lock is taken, Windows raises `PermissionError` ("Permission denied"),
  and other systems raise `BlockingIOError`. We translate either one into
  `AlreadyRunning`. `from e` keeps the original error attached, so a traceback
  still shows what really happened.
- Any *other* `OSError` means something else is wrong, such as a disk problem.
  Calling that "already running" would send whoever is debugging in the wrong
  direction. A bare `raise` passes the original error on unchanged.
- **Order matters** between the two `except` blocks. `PermissionError` is a
  special kind of `OSError`. Python uses the first block that matches, so the
  specific one must come first.
- Both error paths call `os.close(fd)`. Whatever you open, you close, including
  when things fail.
- `self._fd = fd` runs only if no error was raised. We record ownership last,
  after we really own it.

Keeping the descriptor is essential: **the lock lasts as long as the file stays
open.** Close it and the lock is gone.

### 3.6 Giving it back

```python
def release(self) -> None:
    if self._fd is None:
        return
    fd, self._fd = self._fd, None
    try:
        _unlock(fd)
    finally:
        os.close(fd)
```

- The first two lines make it safe to call `release` twice, or without ever
  having acquired. An early `return` like this is called a **guard clause**.
- `fd, self._fd = self._fd, None` assigns two things at once: take the number
  into a local variable and mark the object as not holding the lock.
- `try` / `finally` guarantees that `os.close(fd)` runs even if unlocking fails.

## 4. Using the lock

In `spy/__main__.py`:

```python
def cmd_run(_args: argparse.Namespace) -> int:
    # Before anything else: a second copy must not disarm, or touch the queue.
    lock = InstanceLock(default_lock_path())
    try:
        lock.acquire()
    except AlreadyRunning:
        return _refuse_to_run("spy is already running, so this copy is exiting")
    except OSError as e:
        return _refuse_to_run(f"spy cannot use its lock file: {type(e).__name__}")
    try:
        return _watch()
    finally:
        lock.release()
```

**Position is the most important decision here.** The lock is taken before the
program does anything else. If it were taken after the disarm, the second copy
would already have done damage by the time it was turned away.

**`_watch()`** holds what `cmd_run` used to contain. Moving it into its own
function meant the long body did not have to be indented inside a new `try`, so
the change stays small and easy to review. `cmd_run` now reads like a summary:
get permission, do the work, give permission back.

**`finally`** runs however `_watch()` ends: a normal return, an early return
because the config file is broken, or an exception. The operating system would
release the lock anyway when the process exits, but code that cleans up after
itself keeps working when it is called from somewhere longer-lived, such as a
test.

**The number returned** is the **exit code**. By convention `0` means success
and anything else means failure. Scripts rely on it.

**Refusing when the lock file is unusable.** If the lock cannot even be
attempted, spy does not start. The other choice, running without protection,
would bring back the original problem. This is a judgement, not a law: it
trades a watcher that might lose alerts for one that is visibly not running.

### Saying so when there is no screen

```python
def _refuse_to_run(message: str) -> int:
    log_beside_writer(message)  # under pythonw this is the only trace
    print(message, file=sys.stderr)
    return 1
```

At logon spy runs under `pythonw`, a version of Python with no console window.
There, `print` goes nowhere. A program that quietly does nothing is very hard to
debug, so the refusal is also written to the log file.

That raises a second sharing problem. The first watcher is already writing that
log. Its log handler **rotates**: when the file grows past 1 MB it is renamed and
a new one started. On Windows a file that another process holds open cannot be
renamed. So the second copy does not use the normal setup:

```python
def log_beside_writer(message: str, log_path: Path | None = None) -> None:
    try:
        handler = logging.FileHandler(log_path or default_log_path(), encoding="utf-8")
    except OSError:
        return  # no log to add to; the caller also prints the message
    handler.setFormatter(JsonFormatter(uuid.uuid4().hex[:8]))
    handler.handle(
        logging.LogRecord("spy.cli", logging.WARNING, __file__, 0, message, None, None)
    )
    handler.close()
```

It uses a plain `FileHandler`, which only appends and never renames. It writes
one line in the same JSON format as every other line, and closes the file at
once, so it is in the way for as short a time as possible.

Lesson: **fixing one shared-resource problem can create another.** Ask what else
the second process touches on its way out.

## 5. How it is tested

A test is code that runs your code and fails loudly if the result is wrong.
`assert x` means "x must be true". Run these with:

```powershell
.venv\Scripts\python.exe -m pytest tests/test_instance.py -v
```

| Test | What it proves | Technique to learn |
|---|---|---|
| `test_second_lock_is_refused_until_the_first_is_released` | One holder at a time; a refused attempt does not weaken the holder; releasing twice is harmless | `pytest.raises` checks that an error **is** raised |
| `test_lock_file_left_by_an_earlier_run_does_not_block` | The leftover file means nothing, and its content is not touched | Test the situation after a crash, not just a clean start |
| `test_lock_of_a_killed_process_is_free_again` | The operating system really frees the lock when a process is killed | Start a real second process and kill it |
| `test_second_run_exits_without_changing_anything` | A refused `run` leaves spy armed, does not start the watcher, logs and prints why | Check what must **not** happen |
| `test_run_releases_the_lock_when_it_ends` | An early exit still releases the lock | Force the error path on purpose |
| `test_run_refuses_if_the_lock_file_cannot_be_used` | A different failure is reported as itself | Create the failure with a folder where the file should be |

Three ideas deserve a closer look.

**Replacing parts for a test.** `monkeypatch.setattr(cli, "_watch", ...)`
temporarily swaps the real watcher for a function that fails the test if it is
ever called. pytest puts the original back afterwards.

**Never touch real data.** A shared setup file, `tests/conftest.py`, points
`%APPDATA%` at a temporary folder for every test. Without that, running the
tests could disarm or erase your real spy.

**Waiting honestly.** After a process is killed, Windows may need a moment to
drop its locks. The test does not pause for a fixed time and hope. It tries
again and again until it succeeds or a deadline of five seconds passes:

```python
deadline = time.monotonic() + 5
while True:
    try:
        lock.acquire()
        break
    except AlreadyRunning:
        assert time.monotonic() < deadline, "lock still held by a dead process"
        time.sleep(0.1)
```

`time.monotonic()` is a clock that only moves forward, so a change to the
computer's time cannot confuse it.

### Tests are not the whole proof

The tests lock files within test processes. The real program was also tried on
2026-11-30 with real `pythonw` watchers in a temporary data folder:

- Two started at the same moment: one survived, the other exited with code 1.
- A further `run` while the first was armed exited with code 1, and the first
  stayed armed with the same PID.
- After the first was ended by force, the lock file was still there and a new
  watcher started normally.

## 6. What this lock does not do

Knowing the limits is part of understanding the code.

- **An older copy is invisible to it.** A watcher started from the code before
  this change never takes the lock, so a new one can still start beside it. Quit
  the old one once.
- **It is cooperation, not security.** It protects spy from being started twice
  by accident. Someone at your keyboard can still end the process or delete your
  files.
- **It covers `run` only.** `arm`, `disarm`, `status` and `erase` are short
  commands that are meant to work while the watcher runs, so they take no lock.
  Two of them can still collide with the watcher over `state.json`; that is a
  separate requirement, FR-12.
- **It is per data folder.** Another Windows account has its own folder and can
  run its own spy.
- **Network drives** can handle locks differently. This was not tested; spy's
  folder is normally on the local disk.
- **Systems other than Windows**: the `fcntl` branch was not run for this
  change.

## 7. Try it yourself

Run these in the project folder.

**Experiment 1: watch the lock being refused.** In one terminal:

```powershell
.venv\Scripts\python.exe -c "from pathlib import Path; from spy.instance import InstanceLock; lock = InstanceLock(Path('demo.lock')); lock.acquire(); input('Lock taken. Press Enter to let go.')"
```

Leave it waiting, and run the same command in a second terminal. The second one
ends with `spy.instance.AlreadyRunning`. Above that you can see the
`PermissionError` it was translated from.

**Experiment 2: look at the file.** While the first terminal waits, check the
size of `demo.lock`. It is 0 bytes: the lock is not stored in the file.

**Experiment 3: crash it.** Close the first terminal window without pressing
Enter. Run the command again. It succeeds, although `demo.lock` was left behind.

When you finish, delete `demo.lock`.

## 8. Check your understanding

Try to answer before reading on.

1. Why is "check if the file exists, then create it" unsafe?
2. What would happen if `acquire` did not store `fd` and closed the file at the
   end?
3. Why is `PermissionError` caught before `OSError`?
4. Why does the second copy not call `setup_logging()`?

**Answers.**

1. Another process can act between the check and the creation, so both can pass
   the check. A leftover file after a crash also blocks every later start.
2. Closing the file releases the lock, so the next copy would get it too.
3. `PermissionError` is a kind of `OSError`. The first matching block wins, so
   with the general one first the specific one would never run.
4. It would set up the rotating handler on a log that another process is writing,
   and two processes renaming one log file get in each other's way.

## 9. Words used here

| Word | Meaning |
|---|---|
| Process | One running copy of a program |
| PID | The number the operating system gives a process |
| Race condition | A bug that depends on the timing of things happening together |
| Atomic | Happens as one step that cannot be split |
| Lock | A claim that only one holder can have at a time |
| File descriptor | A number that stands for an open file |
| Blocking | Waiting until something can be done |
| Exception | Python's report that something could not be done |
| Exit code | The number a program returns when it ends; 0 means success |
| Log rotation | Renaming a full log file and starting a new one |
