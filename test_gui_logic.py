"""Tests the GUI *logic* (login flow, rendering) with a fake Tkinter - no windows are opened.

This checks behaviour, not looks. To see the real interface, run main.py.
"""
import importlib
import sys
import tempfile
import types
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import journal_core as jc  # noqa: E402

FAST = 1000


# ---------------------------------------------------------------- fake tkinter
class W:
    """Generic fake widget: remembers options, swallows layout/bind calls."""

    def __init__(self, *args, **kwargs):
        self._opts = dict(kwargs)
        self._value = ""
        self.destroyed = False

    def config(self, **kw):
        self._opts.update(kw)

    configure = config

    def __getitem__(self, key):
        return self._opts.get(key, "normal")

    def get(self, *a):
        return self._value

    def delete(self, *a):
        self._value = ""

    def destroy(self):
        self.destroyed = True

    def winfo_width(self):
        return 400

    def winfo_height(self):
        return 300

    def __getattr__(self, name):  # pack, bind, focus_set, protocol, title, ...
        return lambda *a, **k: None


class TextW(W):
    def insert(self, index, text, *tags):
        self._value += text

    def search(self, *a, **k):
        return ""


class Calls:
    def __init__(self):
        self.reset()

    def reset(self):
        self.info, self.error, self.warning, self.askstring_value = [], [], [], None


def make_fake_tk(calls):
    tk = types.ModuleType("tkinter")
    for n in ("Tk", "Frame", "Canvas", "Label", "Button", "Entry", "Toplevel"):
        setattr(tk, n, type(n, (W,), {}))
    mb = types.ModuleType("tkinter.messagebox")
    mb.showinfo = lambda *a, **k: calls.info.append(a)
    mb.showerror = lambda *a, **k: calls.error.append(a)
    mb.showwarning = lambda *a, **k: calls.warning.append(a)
    st = types.ModuleType("tkinter.scrolledtext")
    st.ScrolledText = type("ScrolledText", (TextW,), {})
    sd = types.ModuleType("tkinter.simpledialog")
    sd.askstring = lambda *a, **k: calls.askstring_value
    tk.messagebox, tk.scrolledtext, tk.simpledialog = mb, st, sd
    return tk, {"tkinter": tk, "tkinter.messagebox": mb, "tkinter.scrolledtext": st, "tkinter.simpledialog": sd}


class GuiCase(unittest.TestCase):
    def setUp(self):
        self.calls = Calls()
        _, mods = make_fake_tk(self.calls)
        saved = {k: sys.modules.get(k) for k in list(mods) + ["gui"]}
        sys.modules.update(mods)
        sys.modules.pop("gui", None)
        self.gui = importlib.import_module("gui")

        def restore():
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

        self.addCleanup(restore)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name) / "data"
        self.root = self.gui.tk.Tk()


class LoginFlowTests(GuiCase):
    def login(self, journal):
        self.success = 0

        def ok():
            self.success += 1

        return self.gui.LoginFrame(self.root, journal, ok)

    def test_first_run_validates_then_creates(self):
        j = jc.Journal(self.dir, iterations=FAST)
        f = self.login(j)
        self.assertTrue(f.first_time)
        f.pw._value, f.confirm._value = "abc", "abc"
        f.submit()
        self.assertIn("at least", f.error["text"])
        self.assertEqual(self.success, 0)
        f.pw._value, f.confirm._value = "longenough", "different1"
        f.submit()
        self.assertIn("match", f.error["text"])
        self.assertFalse(j.is_initialized)
        f.pw._value, f.confirm._value = "longenough", "longenough"
        f.submit()
        self.assertTrue(j.is_initialized)
        self.assertEqual(self.success, 1)

    def test_wrong_password_never_succeeds_and_counts_down(self):
        jc.Journal(self.dir, iterations=FAST).create("secret1")
        j = jc.Journal(self.dir)
        f = self.login(j)
        f.pw._value = "nope"
        f.submit()
        self.assertEqual(self.success, 0)
        self.assertFalse(j.is_unlocked)
        self.assertIn("4 tries left", f.error["text"])

    def test_lockout_after_max_attempts_closes_app(self):
        jc.Journal(self.dir, iterations=FAST).create("secret1")
        f = self.login(jc.Journal(self.dir))
        for _ in range(f.MAX_ATTEMPTS):
            f.pw._value = "bad"
            f.submit()
        self.assertTrue(self.root.destroyed)
        self.assertEqual(self.success, 0)
        self.assertTrue(self.calls.error)

    def test_correct_password_unlocks(self):
        jc.Journal(self.dir, iterations=FAST).create("secret1")
        j = jc.Journal(self.dir)
        f = self.login(j)
        f.pw._value = "secret1"
        f.submit()
        self.assertEqual(self.success, 1)
        self.assertTrue(j.is_unlocked)

    def test_blank_password_is_rejected_inline(self):
        jc.Journal(self.dir, iterations=FAST).create("secret1")
        f = self.login(jc.Journal(self.dir))
        f.pw._value = ""
        f.submit()
        self.assertEqual(self.success, 0)
        self.assertTrue(f.error["text"])

    def test_main_ui_only_built_after_verification(self):
        jc.Journal(self.dir, iterations=FAST).create("secret1")
        built = []
        self.gui.MainFrame = lambda root, journal: built.append(journal)
        app = self.gui.JournalApp(self.root, jc.Journal(self.dir))
        app.login.pw._value = "wrong"
        app.login.submit()
        self.assertEqual(built, [])
        app.login.pw._value = "secret1"
        app.login.submit()
        self.assertEqual(len(built), 1)
        self.assertTrue(built[0].is_unlocked)


class MainFrameTests(GuiCase):
    def make(self):
        j = jc.Journal(self.dir, iterations=FAST)
        j.create("secret1")
        self.j = j
        return self.gui.MainFrame(self.root, j)

    def shown(self, frame):
        return frame.display._value

    def test_welcome_then_empty_journal(self):
        f = self.make()
        self.assertIn("Welcome", self.shown(f))
        f.view_entries()
        self.assertIn("Journal empty", self.shown(f))

    def test_read_all_shows_dates_and_text(self):
        f = self.make()
        self.j.add_entry("alpha entry", when=datetime(2025, 1, 2, 3, 4, 5))
        self.j.add_entry("beta entry", when=datetime(2025, 1, 3, 3, 4, 5))
        f.view_entries()
        out = self.shown(f)
        self.assertIn("Date: Thursday 2 January 2025", out)
        self.assertIn("alpha entry", out)
        self.assertLess(out.index("beta"), out.index("alpha"))  # newest first

    def test_search_results_and_no_match(self):
        f = self.make()
        self.j.add_entry("I love pizza")
        self.calls.askstring_value = "PIZZA"
        f.search_entries()
        self.assertIn("Found in", self.shown(f))
        self.assertIn("I love pizza", self.shown(f))
        self.calls.askstring_value = "zzz"
        f.search_entries()
        self.assertIn("No logs match", self.shown(f))

    def test_cancelled_or_blank_search_changes_nothing(self):
        f = self.make()
        before = self.shown(f)
        for v in (None, "", "   "):
            self.calls.askstring_value = v
            f.search_entries()
            self.assertEqual(self.shown(f), before)

    def test_damaged_entries_show_warning(self):
        f = self.make()
        self.j.add_entry("fine")
        (self.dir / "01-01-2020.txt").write_bytes(b"garbage")
        f.view_entries()
        self.assertIn("damaged", self.shown(f))
        self.assertIn("fine", self.shown(f))

    def test_quit_locks_journal_and_closes(self):
        f = self.make()
        f.quit_app()
        self.assertFalse(self.j.is_unlocked)
        self.assertTrue(self.root.destroyed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
