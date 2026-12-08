"""Approval prompts the user answers outside the agent's view.

Two channels race: a desktop dialog (zenity on Linux, osascript on macOS) and, when configured, a Matrix message the
user reacts to from their phone (kpxc_mcp.matrix). The first answer (Allow or Deny) wins and the other prompt is
withdrawn. A channel that times out or fails is no answer; when no channel answers, the request is denied.
"""

import contextlib
import os
import shutil
import subprocess
import sys
import threading

from . import context, matrix

TIMEOUT = 120
NOTICE_AFTER = 2.0  # KeePassXC answers at once unless one of its own dialogs is open
OSASCRIPT = "/usr/bin/osascript"


class NoAnswer(Exception):
    """A channel ended without the user deciding (timed out, could not show); the other channels still can."""


def _prompt_header(text):
    caller = context.default_cwd()
    title = f"kpxc-mcp: {os.path.basename(caller.rstrip('/')) or caller}" if caller else "kpxc-mcp"
    if caller:
        text = f"Agent working in {caller}\n\n{text}"
    return title, text


def _applescript_quote(text):
    """Quote a Python string as an AppleScript string literal."""
    s = (text.replace("\x00", "")
             .replace("\\", "\\\\")
             .replace('"', '\\"')
             .replace("\r\n", "\n")
             .replace("\r", "\\r")
             .replace("\n", "\\n")
             .replace("\t", "\\t"))
    return f'"{s}"'


class Desktop:
    """A zenity dialog that can be withdrawn while open."""

    def __init__(self):
        self.proc = None

    @staticmethod
    def available():
        return shutil.which("zenity") is not None

    def ask(self, text, options):
        """Returns the chosen key, None when denied or timed out."""
        keys = [k for k, _ in options]
        title, text = _prompt_header(text)
        base = [shutil.which("zenity"), "--no-markup", f"--title={title}", f"--timeout={TIMEOUT}",
                "--cancel-label=Deny", "--icon=dialog-password"]
        if keys == ["once", "always"]:
            # the common case gets three buttons instead of a list to tick
            args = base + ["--question", "--width=560", "--ok-label=Allow once",
                           f"--extra-button={options[1][1]}", f"--text={text}"]
        elif len(options) == 1:
            args = base + ["--question", "--width=560", "--ok-label=Allow",
                           f"--text={text}\n\n{options[0][1]}".rstrip()]
        else:
            args = base + ["--list", "--radiolist", "--width=680", "--height=380", "--ok-label=Allow",
                           f"--text={text}", "--column=", "--column=key", "--column=Entry", "--hide-column=2",
                           "--print-column=2"]
            for i, (key, label) in enumerate(options):
                args += ["TRUE" if i == 0 else "FALSE", key, label]
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            out, _ = self.proc.communicate(timeout=TIMEOUT + 5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise NoAnswer("desktop prompt timed out")
        out = out.strip()
        if keys == ["once", "always"] and self.proc.returncode == 1 and out == options[1][1]:
            return "always"  # zenity reports an extra button as exit 1 with its label on stdout
        if self.proc.returncode == 1:  # Deny
            return None
        if self.proc.returncode != 0:  # 5 = zenity's own timeout; anything else is a dialog that never showed
            raise NoAnswer(f"zenity exited with {self.proc.returncode}")
        if len(options) == 1 or keys == ["once", "always"]:
            return options[0][0]
        return out if out in set(keys) else None

    def withdraw(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


class MacOSDesktop:
    """A native macOS dialog via /usr/bin/osascript that can be withdrawn while open."""

    def __init__(self):
        self.proc = None

    @staticmethod
    def available():
        return sys.platform == "darwin" and os.path.isfile(OSASCRIPT) and os.access(OSASCRIPT, os.X_OK)

    def ask(self, text, options):
        """Returns the chosen key, or None when denied."""
        if not options:
            return None
        keys = [k for k, _ in options]
        title, body = _prompt_header(text)
        timeout = max(1, int(TIMEOUT))
        if keys == ["once", "always"]:
            always_label = options[1][1]
            dialog_text = f"{body}\n\n{always_label}" if always_label and always_label != "Allow always" else body
            script = (
                "try\n"
                f"set r to display dialog {_applescript_quote(dialog_text)} with title {_applescript_quote(title)} "
                'buttons {"Deny", "Allow always", "Allow once"} default button "Allow once" cancel button "Deny" '
                f"with icon caution giving up after {timeout}\n"
                'if gave up of r then return "TIMEOUT"\n'
                'return "BTN:" & (button returned of r)\n'
                "on error number -128\n"
                'return "DENY"\n'
                "end try"
            )
            proc_timeout = TIMEOUT + 5
        elif len(options) == 1:
            dialog_text = f"{body}\n\n{options[0][1]}".rstrip()
            script = (
                "try\n"
                f"set r to display dialog {_applescript_quote(dialog_text)} with title {_applescript_quote(title)} "
                'buttons {"Deny", "Allow"} default button "Allow" cancel button "Deny" '
                f"with icon caution giving up after {timeout}\n"
                'if gave up of r then return "TIMEOUT"\n'
                'return "BTN:" & (button returned of r)\n'
                "on error number -128\n"
                'return "DENY"\n'
                "end try"
            )
            proc_timeout = TIMEOUT + 5
        else:
            items = [f"{i}. {label.replace(chr(13), ' ').replace(chr(10), ' ')}"
                     for i, (_, label) in enumerate(options, 1)]
            quoted_items = ", ".join(_applescript_quote(item) for item in items)
            script = (
                f"set itemsList to {{{quoted_items}}}\n"
                "try\n"
                f"set picked to choose from list itemsList with title {_applescript_quote(title)} "
                f"with prompt {_applescript_quote(body)} default items {{item 1 of itemsList}} "
                'OK button name "Allow" cancel button name "Deny" '
                "multiple selections allowed false empty selection allowed false\n"
                'if picked is false then return "DENY"\n'
                'return "ITEM:" & (item 1 of picked)\n'
                "on error number -128\n"
                'return "DENY"\n'
                "end try"
            )
            proc_timeout = TIMEOUT

        self.proc = subprocess.Popen([OSASCRIPT, "-e", script], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True)
        try:
            out, _ = self.proc.communicate(timeout=proc_timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise NoAnswer("desktop prompt timed out")
        if self.proc.returncode != 0:
            raise NoAnswer(f"osascript exited with {self.proc.returncode}")
        out = out.rstrip("\r\n")
        if out == "DENY":
            return None
        if out == "TIMEOUT":
            raise NoAnswer("desktop prompt timed out")
        if keys == ["once", "always"]:
            if out == "BTN:Allow once":
                return "once"
            if out == "BTN:Allow always":
                return "always"
            raise NoAnswer(f"unexpected osascript output: {out!r}")
        if len(options) == 1:
            if out == "BTN:Allow":
                return options[0][0]
            raise NoAnswer(f"unexpected osascript output: {out!r}")
        if out.startswith("ITEM:"):
            return dict(zip(items, keys)).get(out.removeprefix("ITEM:"))
        raise NoAnswer(f"unexpected osascript output: {out!r}")

    def withdraw(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
            except OSError:
                pass


def _desktop_channel():
    if sys.platform == "darwin" and MacOSDesktop.available():
        return MacOSDesktop()
    if Desktop.available():
        return Desktop()
    return None


def _race(text, options):
    channels = []
    if desk := _desktop_channel():
        channels.append(("desktop", desk))
    phone = matrix.Approver.from_config()
    if phone:
        channels.append(("phone", phone))
    if not channels:
        return None

    done = threading.Event()
    lock = threading.Lock()
    answer = {"failed": 0}

    def run(name, channel):
        try:
            key = channel.ask(text, options)
        except Exception:  # NoAnswer or a broken channel; the others still decide
            with lock:
                answer["failed"] += 1
                if answer["failed"] == len(channels):
                    done.set()
            return
        with lock:
            if "by" not in answer:
                answer.update(by=name, key=key)
                done.set()

    threads = [threading.Thread(target=run, args=c, daemon=True) for c in channels]
    for t in threads:
        t.start()
    done.wait(TIMEOUT + 15)
    for name, channel in channels:
        if name != answer.get("by"):
            channel.withdraw()
    return answer.get("key")


def confirm(text):
    """True only on an explicit Allow."""
    return _race(text, [("allow", "")]) == "allow"


def choose(text, options):
    """Pick one of `options` (list of (key, label)); returns the key, or None when denied."""
    return _race(text, options)


@contextlib.contextmanager
def desktop_dialog_notice(text):
    """Tell the phone when KeePassXC keeps a request waiting on one of its own desktop dialogs (unlock, entry
    access). Those cannot be answered from Matrix, so this is a notice, edited with the outcome, not a prompt."""
    phone = matrix.Approver.from_config()
    posted = threading.Event()

    def post():
        try:
            phone.notify(text)
            posted.set()
        except Exception:
            pass  # the notice is best effort; the desktop dialog still decides

    timer = threading.Timer(NOTICE_AFTER, post) if phone else None
    if timer:
        timer.daemon = True
        timer.start()
    outcome = "KeePassXC answered on the desktop."
    try:
        yield
    except TimeoutError:
        outcome = "Nobody answered KeePassXC's dialog; the request gave up."
        raise
    finally:
        if timer:
            timer.cancel()
            timer.join()
            if posted.is_set():
                phone.resolve(outcome)
