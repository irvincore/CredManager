from __future__ import annotations

import sys


def main() -> int:
    try:
        from credmanager.qt_app import run
    except ModuleNotFoundError as exc:
        if exc.name == "PySide6":
            from tkinter import messagebox

            messagebox.showerror(
                "CredManager",
                "Falta PySide6. Instala las dependencias con:\n\n"
                ".\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt",
            )
            return 1
        raise
    return run()


if __name__ == "__main__":
    raise SystemExit(main())

