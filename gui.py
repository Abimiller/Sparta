"""Tkinter interface for the journal, styled like a pink/purple locking diary.

All decoration (flowers, butterflies, spiral binding, lock) is drawn on
Canvas widgets, so no image files are needed. Every action goes through
journal_core.Journal; this module contains no crypto or file logic.
The main window is only built AFTER the password has been verified.
"""
from __future__ import annotations

import math
import tkinter as tk
from tkinter import messagebox, scrolledtext, simpledialog
from typing import List, Optional, Tuple

import journal_core as jc

# ------------------------------------------------------------------ palette
PLUM = "#7a2b8f"        # translucent purple frame
PLUM_DARK = "#4f1663"
PLUM_LIGHT = "#a652bb"
HOT_PINK = "#ec2a8e"    # diary cover
PINK = "#ff5fb0"
PINK_HOVER = "#ff8ec9"
PALE_PINK = "#ffd6ea"
WHITE = "#ffffff"
SUNNY = "#ffd84d"
INK = "#3a1046"

FONT = "Comic Sans MS"  # rounded, playful; Tk falls back automatically if missing
F_TITLE = (FONT, 26, "bold italic")
F_BIG = (FONT, 13, "bold")
F_BTN = (FONT, 11, "bold")
F_TEXT = (FONT, 11)
F_SMALL = (FONT, 9)


# ------------------------------------------------------------------ drawing helpers
def draw_flower(c: tk.Canvas, x: float, y: float, r: float, petal: str = WHITE, centre: str = SUNNY) -> None:
    for i in range(5):
        a = math.radians(i * 72 - 90)
        px, py = x + r * 0.85 * math.cos(a), y + r * 0.85 * math.sin(a)
        pr = r * 0.62
        c.create_oval(px - pr, py - pr, px + pr, py + pr, fill=petal, outline=PALE_PINK)
    cr = r * 0.4
    c.create_oval(x - cr, y - cr, x + cr, y + cr, fill=centre, outline="")


def draw_butterfly(c: tk.Canvas, x: float, y: float, s: float, colour: str = PINK, outline: str = WHITE) -> None:
    upper = [(0, 0), (-1.0, -0.95), (-1.5, -0.35), (-0.6, 0.12)]
    lower = [(0, 0), (-0.95, 0.15), (-0.85, 0.85), (-0.25, 0.5)]
    for sign in (-1, 1):
        for wing in (upper, lower):
            pts = []
            for px, py in wing:
                pts += [x - sign * px * s, y + py * s]
            c.create_polygon(pts, smooth=True, fill=colour, outline=outline, width=1)
    c.create_line(x, y - 0.5 * s, x, y + 0.7 * s, fill=PLUM_DARK, width=max(2, int(s * 0.12)))
    c.create_line(x, y - 0.5 * s, x - 0.3 * s, y - 0.9 * s, fill=PLUM_DARK)
    c.create_line(x, y - 0.5 * s, x + 0.3 * s, y - 0.9 * s, fill=PLUM_DARK)


def draw_lock(c: tk.Canvas, cx: float, cy: float) -> None:
    c.create_arc(cx - 30, cy - 62, cx + 30, cy - 2, start=0, extent=180, style="arc", width=9, outline=PALE_PINK)
    c.create_rectangle(cx - 46, cy - 22, cx + 46, cy + 42, fill=HOT_PINK, outline=WHITE, width=3)
    c.create_oval(cx - 9, cy - 4, cx + 9, cy + 14, fill=PLUM_DARK, outline="")
    c.create_rectangle(cx - 4, cy + 8, cx + 4, cy + 28, fill=PLUM_DARK, outline="")


class Header(tk.Canvas):
    """Title banner with flowers and butterflies."""

    def __init__(self, master, text: str, height: int = 90, bg: str = HOT_PINK):
        super().__init__(master, height=height, bg=bg, highlightthickness=0)
        self._text = text
        self.bind("<Configure>", self._redraw)

    def _redraw(self, _event=None) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        for fx, fy, fr in ((38, 30, 13), (w - 40, 62, 15), (w * 0.2, 70, 8), (w * 0.82, 22, 9)):
            draw_flower(self, fx, fy, fr)
        draw_butterfly(self, w * 0.12, 38, 15, PALE_PINK, PLUM_LIGHT)
        draw_butterfly(self, w * 0.9, 38, 12, PALE_PINK, PLUM_LIGHT)
        self.create_text(w / 2 + 2, h / 2 + 2, text=self._text, font=F_TITLE, fill=PLUM_DARK)
        self.create_text(w / 2, h / 2, text=self._text, font=F_TITLE, fill=WHITE)


class Spiral(tk.Canvas):
    """Spiral-notebook binding down the left edge."""

    def __init__(self, master, bg: str = HOT_PINK):
        super().__init__(master, width=46, bg=bg, highlightthickness=0)
        self.bind("<Configure>", self._redraw)

    def _redraw(self, _event=None) -> None:
        self.delete("all")
        for y in range(18, self.winfo_height() - 8, 24):
            self.create_oval(2, y - 7, 22, y + 7, outline=PLUM_DARK, width=3)
            self.create_line(12, y, 44, y, fill=PLUM_DARK, width=3)
            self.create_oval(32, y - 3, 38, y + 3, fill=PALE_PINK, outline="")


def pink_button(master, text: str, command, width: int = 13, bg: str = PINK) -> tk.Button:
    b = tk.Button(master, text=text, command=command, width=width, font=F_BTN, bg=bg, fg=WHITE,
                  activebackground=PINK_HOVER, activeforeground=WHITE, relief="raised", bd=3,
                  cursor="hand2", highlightthickness=0)
    b.bind("<Enter>", lambda _e: b.config(bg=PINK_HOVER) if str(b["state"]) == "normal" else None)
    b.bind("<Leave>", lambda _e: b.config(bg=bg))
    return b


def styled_entry(master, show: Optional[str] = None) -> tk.Entry:
    return tk.Entry(master, show=show, font=F_BIG, justify="center", relief="flat", bd=0, fg=INK,
                    highlightthickness=3, highlightbackground=PALE_PINK, highlightcolor=WHITE)


# ------------------------------------------------------------------ login
class LoginFrame(tk.Frame):
    """Password screen. Verifies the password with Journal.unlock() BEFORE the main UI exists."""

    MAX_ATTEMPTS = 5
    MIN_PASSWORD_LEN = 6

    def __init__(self, root: tk.Tk, journal: jc.Journal, on_success):
        super().__init__(root, bg=PLUM)
        self.root, self.journal, self.on_success = root, journal, on_success
        self.first_time = not journal.is_initialized
        self.attempts = 0
        self.pack(fill="both", expand=True)

        art = tk.Canvas(self, width=400, height=170, bg=PLUM, highlightthickness=0)
        art.pack(pady=(14, 0))
        draw_lock(art, 200, 100)
        draw_flower(art, 60, 40, 16)
        draw_flower(art, 345, 130, 14)
        draw_butterfly(art, 340, 45, 20, PINK, WHITE)
        draw_butterfly(art, 62, 125, 14, PALE_PINK, PLUM_LIGHT)

        panel = tk.Frame(self, bg=HOT_PINK, padx=26, pady=16, bd=4, relief="ridge")
        panel.pack(padx=30, pady=8, fill="x")
        heading = "Make a secret password" if self.first_time else "Enter your secret password"
        tk.Label(panel, text=heading, font=F_BIG, bg=HOT_PINK, fg=WHITE).pack(pady=(0, 8))

        self.pw = styled_entry(panel, show="*")
        self.pw.pack(fill="x", ipady=5)
        self.confirm: Optional[tk.Entry] = None
        if self.first_time:
            tk.Label(panel, text="Type it again", font=F_SMALL, bg=HOT_PINK, fg=WHITE).pack(pady=(8, 2))
            self.confirm = styled_entry(panel, show="*")
            self.confirm.pack(fill="x", ipady=5)
            self.confirm.bind("<Return>", self.submit)
            tk.Label(panel, text=f"at least {self.MIN_PASSWORD_LEN} characters - don't forget it, "
                     "nobody can recover your diary!", font=F_SMALL, bg=HOT_PINK, fg=PALE_PINK,
                     wraplength=320).pack(pady=(6, 0))
        self.pw.bind("<Return>", self.submit)

        self.error = tk.Label(panel, text="", font=F_SMALL, bg=HOT_PINK, fg=SUNNY, wraplength=320)
        self.error.pack(pady=(8, 4))
        self.button = pink_button(panel, "Create" if self.first_time else "Unlock", self.submit, 14, PLUM_LIGHT)
        self.button.pack(pady=(4, 0))
        self.pw.focus_set()

    def _set_error(self, msg: str) -> None:
        self.error.config(text=msg)

    def submit(self, _event=None) -> None:
        password = self.pw.get()
        if self.first_time:
            if len(password) < self.MIN_PASSWORD_LEN:
                return self._set_error(f"Password needs at least {self.MIN_PASSWORD_LEN} characters")
            if self.confirm is not None and password != self.confirm.get():
                return self._set_error("The two passwords don't match")
            try:
                self.journal.create(password)
            except (jc.JournalError, OSError, ValueError) as exc:
                return self._set_error(f"Could not create journal: {exc}")
            messagebox.showinfo("Setup", "Password locked in!", parent=self.root)
            return self.on_success()

        if not password:
            return self._set_error("Please type your password")
        self.button.config(state="disabled", text="Unlocking...")
        self.update_idletasks()
        try:
            self.journal.unlock(password)
        except jc.AuthenticationError:
            self.attempts += 1
            left = self.MAX_ATTEMPTS - self.attempts
            if left <= 0:
                messagebox.showerror("Access denied", "Too many wrong passwords. Closing.", parent=self.root)
                self.root.destroy()
                return
            self.pw.delete(0, "end")
            self.button.config(state="normal", text="Unlock")
            return self._set_error(f"Wrong password - {left} {'try' if left == 1 else 'tries'} left")
        except (jc.JournalError, OSError) as exc:
            messagebox.showerror("Error", f"Could not open the journal:\n{exc}", parent=self.root)
            self.root.destroy()
            return
        self.on_success()


# ------------------------------------------------------------------ main window
class MainFrame(tk.Frame):
    def __init__(self, root: tk.Tk, journal: jc.Journal):
        super().__init__(root, bg=PLUM)
        self.root, self.journal = root, journal
        self.pack(fill="both", expand=True, padx=14, pady=14)

        cover = tk.Frame(self, bg=HOT_PINK, bd=4, relief="ridge")
        cover.pack(fill="both", expand=True)
        Spiral(cover).pack(side="left", fill="y")
        body = tk.Frame(cover, bg=HOT_PINK)
        body.pack(side="left", fill="both", expand=True, padx=(4, 12), pady=8)

        Header(body, "My Secret Journal").pack(fill="x")

        row = tk.Frame(body, bg=HOT_PINK)
        row.pack(pady=8)
        pink_button(row, "New Entry", self.new_entry_window).pack(side="left", padx=5)
        pink_button(row, "Read All", self.view_entries).pack(side="left", padx=5)
        pink_button(row, "Search", self.search_entries).pack(side="left", padx=5)
        pink_button(row, "Lock & Quit", self.quit_app, 12, PLUM_LIGHT).pack(side="left", padx=5)

        page = tk.Frame(body, bg=WHITE, bd=0, highlightthickness=4, highlightbackground=PALE_PINK)
        page.pack(fill="both", expand=True)
        self.display = scrolledtext.ScrolledText(page, font=F_TEXT, wrap="word", bg="#fff8fc", fg=INK,
                                                 relief="flat", padx=10, pady=8)
        self.display.pack(fill="both", expand=True)
        self.display.tag_configure("date", font=(FONT, 12, "bold"), foreground=HOT_PINK)
        self.display.tag_configure("rule", foreground=PLUM_LIGHT)
        self.display.tag_configure("hit", background=SUNNY)
        self.display.tag_configure("warn", foreground="#b00020")

        tk.Label(body, text=f"Saved privately in: {journal.data_dir}", font=F_SMALL, bg=HOT_PINK,
                 fg=PALE_PINK, anchor="w").pack(fill="x", pady=(6, 0))
        self._render([("Welcome! Pick an option to continue", None)])

    # -- rendering
    def _render(self, parts: List[Tuple[str, Optional[str]]], keyword: Optional[str] = None) -> None:
        d = self.display
        d.config(state="normal")
        d.delete("1.0", "end")
        for text, tag in parts:
            d.insert("end", text, tag or ())
        if keyword:
            start = "1.0"
            while True:
                pos = d.search(keyword, start, stopindex="end", nocase=True)
                if not pos:
                    break
                end = f"{pos}+{len(keyword)}c"
                d.tag_add("hit", pos, end)
                start = end
        d.config(state="disabled")
        d.yview_moveto(0)

    def _problem_parts(self) -> List[Tuple[str, Optional[str]]]:
        if not self.journal.problems:
            return []
        n = len(self.journal.problems)
        return [(f"\n(!) {n} damaged {'entry was' if n == 1 else 'entries were'} skipped "
                 f"(file may be corrupted or tampered with).\n", "warn")]

    # -- actions
    def new_entry_window(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("Write new entry")
        win.configure(bg=PLUM)
        win.geometry("560x470")
        win.transient(self.root)
        tk.Label(win, text="Dear Diary...", font=F_BIG, bg=PLUM, fg=WHITE).pack(pady=(10, 4))
        box = scrolledtext.ScrolledText(win, width=60, height=16, font=F_TEXT, wrap="word", bg="#fff8fc",
                                        fg=INK, relief="flat", padx=8, pady=6)
        box.pack(padx=14, pady=4, fill="both", expand=True)
        box.focus_set()

        def commit_save() -> None:
            try:
                self.journal.add_entry(box.get("1.0", "end"))
            except jc.EmptyEntryError:
                messagebox.showwarning("Warning", "Cannot save empty entry", parent=win)
                return
            except (jc.JournalError, OSError) as exc:
                messagebox.showerror("Error", f"Could not save entry:\n{exc}", parent=win)
                return
            messagebox.showinfo("Success", "Entry Saved", parent=win)
            win.destroy()
            self.view_entries()

        pink_button(win, "Save entry", commit_save, 16).pack(pady=10)

    def view_entries(self) -> None:
        try:
            entries = self.journal.read_entries()
        except jc.JournalError as exc:
            messagebox.showerror("Error", str(exc), parent=self.root)
            return
        if not entries:
            self._render([("Journal empty :(", None)] + self._problem_parts())
            return
        parts: List[Tuple[str, Optional[str]]] = []
        last = None
        for e in entries:
            if e.day != last:
                parts += [(f"\n Date: {e.date_label}\n", "date"), ("=" * 40 + "\n", "rule")]
                last = e.day
            parts.append((e.text + "\n", None))
        self._render(parts + self._problem_parts())

    def search_entries(self) -> None:
        keyword = simpledialog.askstring("Search", "Enter keyword:", parent=self.root)
        if not keyword or not keyword.strip():
            return
        keyword = keyword.strip()
        try:
            hits = self.journal.search(keyword)
        except jc.JournalError as exc:
            messagebox.showerror("Error", str(exc), parent=self.root)
            return
        parts: List[Tuple[str, Optional[str]]] = [(f" Search Results for: '{keyword}'\n", "date"),
                                                  ("=" * 40 + "\n", "rule")]
        for e in hits:
            parts += [(f"Found in [{e.date_label}]:\n", "date"), (e.text + "\n", None), ("=" * 20 + "\n", "rule")]
        if not hits:
            parts.append(("\n No logs match", None))
        self._render(parts + self._problem_parts(), keyword if hits else None)

    def quit_app(self) -> None:
        self.journal.lock()
        self.root.destroy()


# ------------------------------------------------------------------ app
class JournalApp:
    def __init__(self, root: tk.Tk, journal: jc.Journal):
        self.root, self.journal = root, journal
        root.title("My Secret Journal")
        root.configure(bg=PLUM)
        root.geometry("460x560")
        root.resizable(False, False)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.login = LoginFrame(root, journal, self.open_main)

    def open_main(self) -> None:
        self.login.destroy()
        self.root.resizable(True, True)
        self.root.geometry("820x700")
        self.root.minsize(660, 520)
        MainFrame(self.root, self.journal)

    def close(self) -> None:
        self.journal.lock()
        self.root.destroy()


def run(data_dir=None) -> None:
    journal = jc.Journal(data_dir)  # defaults to ./journal_data inside the project folder
    root = tk.Tk()
    JournalApp(root, journal)
    root.mainloop()
