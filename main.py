"""Start the journal: python main.py   (optionally: python main.py --data-dir SOME\\FOLDER)"""
import argparse

import gui


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypted diary")
    parser.add_argument("--data-dir", default=None,
                        help="where to keep the journal (default: ./journal_data next to this file)")
    gui.run(parser.parse_args().data_dir)


if __name__ == "__main__":
    main()
