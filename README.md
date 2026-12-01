# Secret Journal (refactored)

Encrypted diary with a pink/purple locking-diary look. Create, read and search entries. Dates are shown the British way (e.g. Tuesday 1 December 2026) and the newest entries come first.

## Run (Windows)
Open a terminal in this folder (`C:\Users\abi12\OneDrive\Documents\Journal-agent`):

    pip install -r requirements.txt
    python main.py          (or double-click run_journal.bat)

Your diary is stored in `.\journal_data\` inside this folder (never in your home folder).
Use another folder with `python main.py --data-dir D:\somewhere` or the `JOURNAL_DATA_DIR` environment variable.

## Test
    python -m pytest -v     (or: python -m unittest discover -s tests -v, or run_tests.bat)

Tests use temporary folders, so they never touch your real diary, and open no windows.

## Moving your old diary
Copy the old `journal.salt` and all `DD-MM-YYYY.txt` files from `C:\Users\abi12\Journal.interfaced`
into `journal_data\`. On first login with your old password it is upgraded automatically
(stronger key derivation); untouched copies are kept in `journal_data\backup_legacy\`.

## Files
- `journal_core.py` - encryption, key derivation, storage, search (no Tkinter)
- `gui.py` - the diary-styled interface (all decoration drawn in code)
- `main.py` - entry point
- `tests/` - automated tests

Forgotten passwords cannot be recovered - that's the point of encryption.
