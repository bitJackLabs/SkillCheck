# SPDX-License-Identifier: LicenseRef-MITNC-1.1
"""Build a SkillCheck command for review. No scanner or shell is started."""
import os
from pathlib import Path
import re
import shlex
import sys
import unicodedata

HOME = Path(__file__).resolve().parent
SCANNER = HOME / "verify_external_skills.py"
WINDOWS = sys.platform == "win32"
TEXT_LIMIT = "10000000"
BINARY_LIMIT = "50000000"


def console_python(executable):
    path = Path(executable)
    if path.name.lower() == "pythonw.exe":
        return path.with_name("python.exe")
    return path


def check_printable(value):
    if any(not c.isprintable() or unicodedata.category(c) == "Cf" for c in value):
        raise ValueError("Remove line breaks, tabs or hidden characters from the inputs.")


def powershell_quote(value):
    # PowerShell also recognizes typographic apostrophes as string delimiters.
    check_printable(value)
    if '"' in value:
        raise ValueError("Remove double quotes from the input.")
    return "'" + re.sub(r"['\u2018-\u201b]", lambda m: m[0] * 2, value) + "'"


def full_path(value, label):
    check_printable(value)
    value = value.strip()
    if os.name == "nt" and value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    path = Path(value)
    if not path.is_absolute():
        raise ValueError(f"Choose or paste the full {label} path.")
    return Path(os.path.normpath(path))


def build_command(folder, *, mode="auto", strict=False, json_output=False,
                  report="", match="", text_limit=TEXT_LIMIT, binary_limit=BINARY_LIMIT,
                  powershell=WINDOWS, python=None, scanner=SCANNER):
    target = full_path(folder, "folder")
    interpreter = console_python(python or sys.executable)
    flags = []
    options = {"auto": "", "off": "--static-only", "required": "--require-defender"}
    if options[mode]:
        flags.append(options[mode])
    if strict:
        flags.append("--strict")
    if json_output:
        flags.append("--json")
    if match:
        check_printable(match)
        if not match.strip():
            raise ValueError("Enter a subfolder name fragment or clear the filter.")
        flags.append("--match=" + match)
    for kind, value, default in [("text", text_limit, TEXT_LIMIT),
                                 ("binary", binary_limit, BINARY_LIMIT)]:
        if not re.fullmatch(r"[0-9]{1,18}", value):
            raise ValueError(f"Use a whole number of bytes for the {kind} limit.")
        if int(value) != int(default):
            flags.extend([f"--max-{kind}-bytes", str(int(value))])
    if report:
        out = full_path(report, "report")
        if out.suffix.lower() != ".json":
            raise ValueError("Choose a report file ending in .json.")
        if out.is_relative_to(target):
            raise ValueError("Save the report outside the folder being checked.")
        flags.extend(["--json-out", str(out)])
    args = [str(interpreter), "-I", "-S", "-B", str(scanner), *flags, str(target)]
    for arg in args:
        check_printable(arg)
    if powershell:
        # Only fixed option names and numbers are allowed outside quoted strings.
        return "& " + " ".join(a if re.fullmatch(r"-[ISB]|--[a-z-]+|[0-9]+", a)
                                else powershell_quote(a) for a in args)
    return shlex.join(args)


def guidance(mode, windows=WINDOWS):
    if not windows:
        return "Open Terminal, paste the command and press Return."
    if mode == "off":
        return "Use a regular PowerShell window. Administrator access is unnecessary for static checks."
    return "For Microsoft Defender, open PowerShell with “Run as administrator”."


# Load Tk only when opening the window. Headless systems can still run the CLI and tests.
def main():
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
        from tkinter.scrolledtext import ScrolledText
    except ImportError:
        sys.exit("This window needs Tkinter. See README.md for command-line use.")

    if WINDOWS:
        import ctypes
        ctypes.WinDLL("user32.dll", winmode=0x800).SetProcessDPIAware()

    root = tk.Tk()
    root.title("SkillCheck  •  Command builder")
    root.withdraw()
    scale = root.winfo_fpixels("1i") / 96

    def px(n):
        return round(n * scale)

    navy, ink, muted = "#122438", "#172e42", "#455d70"
    light, white, border = "#eef3f6", "#ffffff", "#c8d6df"
    teal, mint = "#086b60", "#75e0c0"
    face = "Segoe UI" if WINDOWS else "TkDefaultFont"
    mono = "Consolas" if WINDOWS else "TkFixedFont"
    if not WINDOWS:
        from tkinter import font
        face = font.nametofont(face).actual("family")
        mono = font.nametofont(mono).actual("family")
    root.configure(bg=light)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", font=(face, 10), background=white, foreground=ink)
    style.configure("TEntry", fieldbackground=white, padding=px(6), bordercolor=border,
                    lightcolor=white, darkcolor=white)
    style.map("TEntry", bordercolor=[("focus", teal)])
    style.configure("TButton", background="#e0f2ed", foreground="#075d52",
                    padding=(px(14), px(7)), font=(face, 10, "bold"), borderwidth=0)
    style.map("TButton", background=[("pressed", "#abd9ce"), ("active", "#c8ebe1")])
    style.configure("Copy.TButton", background=mint, foreground=navy)
    style.map("Copy.TButton", background=[("disabled", "#344c60"), ("active", "#abf4db")],
              foreground=[("disabled", "#c3cfdd")])
    for control in ("TRadiobutton", "TCheckbutton"):
        style.configure(control, font=(face, 10, "bold"), background=white, padding=0)
        style.map(control, background=[("active", white)], foreground=[("active", teal)],
                  indicatorbackground=[("selected", teal), ("!selected", white)],
                  indicatorforeground=[("selected", white)])

    def label(parent, text, size=10, color=ink, bold=False, **kw):
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w", justify="left",
                        font=(face, size, "bold" if bold else "normal"), padx=0, pady=0, **kw)

    def card(parent):
        return tk.Frame(parent, bg=white, padx=px(18), pady=px(13),
                        highlightbackground=border, highlightthickness=1)

    def help_text(parent, text):
        note = label(parent, text, 9, muted)
        note.bind("<Configure>", lambda e: note.configure(wraplength=max(1, e.width - 2)))
        return note

    def open_readme():
        try:
            doc = (HOME / "README.md").read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            messagebox.showerror("SkillCheck", "Cannot read README.md beside SkillCheck.pyw.", parent=root)
            return
        window = tk.Toplevel(root)
        window.title("SkillCheck  •  README")
        window.geometry(f"{min(px(800), root.winfo_screenwidth()-60)}x{min(px(640), root.winfo_screenheight()-110)}")
        reader = ScrolledText(window, wrap="word", bg=white, fg=ink, font=(face, 11),
                              relief="flat", padx=px(24), pady=px(16), spacing3=px(4))
        reader.pack(fill="both", expand=True)
        reader.tag_configure("heading", font=(face, 14, "bold"), foreground=teal, spacing1=px(10))
        reader.tag_configure("code", font=(mono, 10), background=light)
        in_code = False
        for line in doc.splitlines():
            if line.startswith(("~~~", "```")):
                in_code = not in_code
            elif not in_code and line.startswith("#"):
                reader.insert("end", line.lstrip("# ") + "\n", "heading")
            else:
                reader.insert("end", line + "\n", "code" if in_code else "body")
        reader.configure(state="disabled")
        reader.focus_set()
        window.bind("<Escape>", lambda _: window.destroy())

    values = {k: tk.StringVar(root, v) for k, v in {
        "folder": "", "mode": "auto" if WINDOWS else "off", "report": "", "match": "",
        "text_limit": TEXT_LIMIT, "binary_limit": BINARY_LIMIT,
    }.items()}
    values.update(strict=tk.BooleanVar(root), json_output=tk.BooleanVar(root))

    def choose_folder():
        path = filedialog.askdirectory(parent=root, title="Choose the folder to inspect", mustexist=True)
        if path:
            values["folder"].set(os.path.normpath(path))

    def choose_report():
        path = filedialog.asksaveasfilename(parent=root, title="Choose where the scan will save JSON",
                                          defaultextension=".json", filetypes=[("JSON report", "*.json")])
        if path:
            values["report"].set(os.path.normpath(path))

    header = tk.Frame(root, bg=navy, padx=px(24), pady=px(14))
    header.pack(fill="x")
    badge = tk.Canvas(header, width=px(40), height=px(44), bg=navy, highlightthickness=0)
    badge.pack(side="left", padx=(0, px(12)))
    badge.create_polygon([px(i) for i in (20, 1, 37, 7, 36, 26, 30, 35, 20, 42, 10, 35, 4, 26, 3, 7)],
                         fill=mint, outline="")
    badge.create_line([px(i) for i in (11, 20, 18, 27, 29, 14)], width=px(4), fill=navy,
                      capstyle="round", joinstyle="round")
    brand = tk.Frame(header, bg=navy)
    brand.pack(side="left")
    label(brand, "SkillCheck", 18, white, True).pack(anchor="w")
    label(brand, "Build a command here. Run it yourself when ready.", 10, "#c6d8e6").pack()
    guide = tk.Frame(header, bg=navy)
    guide.pack(side="right")
    ttk.Button(guide, text="Open README", command=open_readme).pack(anchor="e")
    label(guide, "Read the local guide.", 9, "#c6d8e6").pack(anchor="e", pady=(px(2), 0))

    # Pin the preview so it stays visible on smaller screens and at high DPI.
    footer = tk.Frame(root, bg=navy, padx=px(24), pady=px(14))
    footer.pack(side="bottom", fill="x")
    footer.columnconfigure(0, weight=1)
    label(footer, "PowerShell command" if WINDOWS else "Terminal command", 13, white, True).grid(
        row=0, column=0, sticky="w")
    hint = label(footer, "", 10, mint)
    hint.bind("<Configure>", lambda e: hint.configure(wraplength=max(1, e.width - 2)))
    hint.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(px(4), px(9)))
    preview = ScrolledText(footer, width=1, height=4, font=(mono, 10), bg="#091929",
                           fg="#d7f7ed", selectbackground=teal, wrap="char", relief="flat",
                           padx=px(10), pady=px(9), borderwidth=0, state="disabled")
    preview.grid(row=2, column=0, columnspan=2, sticky="ew")
    feedback = label(footer, "", 9, "#c6d8e6")
    feedback.grid(row=3, column=0, columnspan=2, sticky="w", pady=(px(6), 0))
    command = ""

    def copy_command():
        if not command:
            return
        try:
            root.clipboard_clear()
            root.clipboard_append(command)
            feedback.configure(text="Copied. Paste into your terminal and press Enter when ready.", fg=mint)
        except tk.TclError:
            feedback.configure(text="Clipboard unavailable. Select the command and copy it manually.", fg="#ffd389")

    copy = ttk.Button(footer, text="Copy command", command=copy_command, style="Copy.TButton")
    copy.grid(row=0, column=1, sticky="e")
    viewport = tk.Canvas(root, bg=light, highlightthickness=0, width=1, height=1)
    scroll = ttk.Scrollbar(root, orient="vertical", command=viewport.yview)
    viewport.pack(fill="both", expand=True)
    viewport.configure(yscrollcommand=scroll.set)
    body = tk.Frame(viewport, bg=light, padx=px(20), pady=px(14))
    body.columnconfigure((0, 1), weight=1, uniform="panels")
    item = viewport.create_window(0, 0, window=body, anchor="nw")
    viewport.bind("<Configure>", lambda e: viewport.itemconfigure(item, width=e.width))

    def fit_body(event):
        viewport.configure(scrollregion=viewport.bbox("all"))
        if body.winfo_reqheight() > viewport.winfo_height():
            if not scroll.winfo_manager():
                scroll.pack(side="right", fill="y", before=viewport)
        elif scroll.winfo_manager():
            viewport.yview_moveto(0)
            scroll.pack_forget()

    body.bind("<Configure>", fit_body)
    viewport.bind("<Configure>", fit_body, add="+")

    def wheel(event):
        if event.widget.winfo_toplevel() == root and body.winfo_height() > viewport.winfo_height():
            if event.widget not in (preview, preview.vbar):
                up = event.num == 4 or event.delta > 0
                viewport.yview_scroll(-1 if up else 1, "units")

    for event in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        root.bind(event, wheel)

    target = card(body)
    target.grid(row=0, column=0, columnspan=2, sticky="ew")
    target.columnconfigure(0, weight=1)
    label(target, "Folder to inspect", 12, bold=True).grid(row=0, column=0, sticky="w")
    help_text(target, "Browse for a local repository or skill, or paste its full folder path.").grid(
        row=1, column=0, columnspan=2, sticky="ew", pady=(px(2), px(7)))
    folder = ttk.Entry(target, textvariable=values["folder"], width=1)
    folder.grid(row=2, column=0, sticky="ew")
    ttk.Button(target, text="Browse…", command=choose_folder).grid(row=2, column=1, padx=(px(10), 0))

    def choice(parent, key, title, note, value=None):
        if value is None:
            control = ttk.Checkbutton(parent, text=title, variable=values[key])
        else:
            control = ttk.Radiobutton(parent, text=title, variable=values[key], value=value)
        control.pack(anchor="w", pady=(px(8), 0))
        help_text(parent, note).pack(fill="x", padx=(px(21), 0), pady=(px(2), 0))

    modes = card(body)
    modes.grid(row=1, column=0, sticky="nsew", padx=(0, px(6)), pady=px(12))
    label(modes, "Scan mode", 12, bold=True).pack(anchor="w")
    if WINDOWS:
        choice(modes, "mode", "Automatic", "Run Microsoft Defender first, then SkillCheck.", "auto")
    choice(modes, "mode", "Static only", "Use SkillCheck alone. Skip the Defender scan.", "off")
    if WINDOWS:
        choice(modes, "mode", "Require Defender",
               "Always require a clear result. On Windows, Automatic already does this.", "required")
    else:
        help_text(modes, "The Defender integration is available on Windows. This command uses your local Python installation.").pack(fill="x", pady=px(12))

    results = card(body)
    results.grid(row=1, column=1, sticky="nsew", padx=(px(6), 0), pady=px(12))
    label(results, "Checks and reports", 12, bold=True).pack(anchor="w")
    choice(results, "strict", "Strict mode", "Fail on any finding, broken link or incomplete scan.")
    choice(results, "json_output", "Print JSON", "Show structured data instead of the usual summary.")
    save = tk.Frame(results, bg=white)
    save.pack(fill="x", pady=(px(10), px(3)))
    ttk.Entry(save, textvariable=values["report"], width=1).pack(side="left", fill="x", expand=True)
    ttk.Button(save, text="Save as…", command=choose_report).pack(side="right", padx=(px(8), 0))
    help_text(results, "Optional. Pick a JSON report path outside the target. Clear it to skip saving.").pack(fill="x")

    extra = card(body)
    extra.grid(row=2, column=0, columnspan=2, sticky="ew")
    extra.columnconfigure((0, 1, 2), weight=1, uniform="fields")
    for i, (key, title, note) in enumerate([
        ("match", "Subfolder filter", "Optional. Only scan immediate subfolders containing this text."),
        ("text_limit", "Text limit in bytes", "Largest text file to scan. Zero removes the text limit."),
        ("binary_limit", "Binary limit in bytes", "Largest binary or archive to scan. Zero skips nonempty ones."),
    ]):
        pad = (0 if i == 0 else px(10), 0 if i == 2 else px(10))
        label(extra, title, bold=True).grid(row=0, column=i, sticky="w", padx=pad)
        ttk.Entry(extra, textvariable=values[key], width=1).grid(row=1, column=i, sticky="ew", padx=pad, pady=px(5))
        help_text(extra, note).grid(row=2, column=i, sticky="new", padx=pad)

    def update(*_):
        nonlocal command
        opts = {k: v.get() for k, v in values.items()}
        admin = WINDOWS and opts["mode"] != "off"
        hint.configure(text=guidance(opts["mode"]), fg="#ffda91" if admin else mint)
        try:
            if not SCANNER.is_file() or not console_python(sys.executable).is_file():
                raise ValueError("Cannot find the scanner or console Python. Check the installation.")
            command = build_command(**opts)
            text = command
        except ValueError as exc:
            command = ""
            text = str(exc)
        copy.configure(state="normal" if command else "disabled")
        preview.configure(state="normal", fg="#d7f7ed" if command else "#ffda91")
        preview.delete("1.0", "end")
        preview.insert("1.0", text)
        preview.configure(state="disabled")
        feedback.configure(text="Copy the complete line to the clipboard. Nothing runs from this window.", fg="#c6d8e6")

    for variable in values.values():
        variable.trace_add("write", update)
    update()
    width = min(px(920), root.winfo_screenwidth() - px(40))
    height = min(px(814), root.winfo_screenheight() - px(100))
    root.minsize(min(px(740), width), min(px(560), height))
    root.geometry(f"{width}x{height}")
    root.deiconify()
    folder.focus_set()
    root.mainloop()


if __name__ == "__main__":
    main()
