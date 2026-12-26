# SkillCheck

Review a local AI agent skill or third-party repository before deciding whether to use it. SkillCheck looks for instructions that bypass approval, hidden text, references to credentials, code execution, installation scripts, Git hooks and suspicious archive entries. It shows where to look and why a match matters.

SkillCheck never imports, installs or runs the code it inspects. It does not grant approval. A clean result cannot prove a project is safe.

## Build a command with the desktop app

Use Python 3.10 or newer. Keep SkillCheck in a trusted folder separate from the projects you inspect. The desktop app uses Python's Tkinter window toolkit. The scanner itself needs only the Python standard library.

1. On Windows, double-click **Open SkillCheck.cmd**. If file extensions are hidden, it appears as **Open SkillCheck**. Keep the files together. You do not need administrator access to open the builder. On macOS or Linux with Tkinter, use `python3 -I -S -B ./SkillCheck.pyw`.
2. Click **Browse** or paste a full folder path. Choose **Static only** to skip Defender, or leave **Automatic** selected on Windows to include Defender. Select **Strict mode** to fail on any finding. The command updates as you make changes.
3. **Print JSON** changes what appears in the terminal. **Save as** adds an optional report file to the command. Choose a new file outside the target. Running the command can overwrite an existing report. Leave the subfolder filter blank to check the chosen folder itself.
4. Select **Copy command**. Review the line, paste it in your terminal, and press Enter when ready. The window does not run scans, save reports or request administrator rights. **Open README** displays this guide locally.

**Windows permissions** — For a Defender scan, open PowerShell with **Run as administrator**, as described in [Microsoft's instructions](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus). Verify the Python and scanner paths before using an elevated window. For static-only checks, use a regular PowerShell window.

If Windows asks which app should open `.pyw` files, close the prompt and use **Open SkillCheck.cmd**. The launcher uses Python directly and leaves your file associations alone. A console window may appear briefly. You can also open PowerShell in the SkillCheck folder and run `python -I -S -B .\SkillCheck.pyw`.

The copied command contains local paths. Keep it private. If Tkinter is unavailable, use the scanner directly.

## Run a scan from a terminal

Open a terminal in the SkillCheck folder. Replace the sample path with the folder you want to check. You can also give the full path to the scanner from any working directory. The Python flags keep local imports and startup customization out of the scan and prevent bytecode cache writes.

**Windows (PowerShell)**

```powershell
python -I -S -B .\verify_external_skills.py "D:\Projects\example skill"
```

**macOS or Linux**

```sh
python3 -I -S -B ./verify_external_skills.py "$HOME/Projects/example skill"
```

Supply one or more explicit folders. Relative paths start in your terminal's current directory. Use `.` to check that directory. Without a target, the tool stops. It never searches beside itself automatically.

## Microsoft Defender

On Windows the command first inventories paths without reading source text. If this step finds links, special files or unreadable paths, SkillCheck skips the Defender folder scan and marks the check incomplete. Otherwise it calls Windows' installed `MpCmdRun.exe` for that folder, waits for it to finish, then runs its own static checks. It never requests elevation, installs antivirus software or changes Defender settings.

The [Defender custom scan](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus) uses `-DisableRemediation`. That scan ignores exclusions, checks archives and reports detections without taking cleanup actions. Windows real-time protection still operates independently. Defender can record logs and send file information or samples to Microsoft according to your [cloud settings](https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-microsoft-antivirus-sample-submission). For sensitive code, review those settings or use `--static-only`.

- **Clear** means Defender returned a successful completion message with no reported threats.
- **Detected** means a threat was reported. Recognized threat names and matching relative file paths appear when available. Raw Defender output is omitted.
- **Unavailable, unsafe target or inconclusive** means SkillCheck could not establish a clear result. Static checks still run where possible. Missing permissions, errors, translated messages or unfamiliar output can produce these results.
- **Unsupported** means the operating system has no SkillCheck Defender integration. macOS and Linux use the static scanner automatically.
- **Off** means you selected `--static-only`.

Defender results can change with antivirus updates. Use `--static-only` for repeatable checks on the same files with the same Python and SkillCheck versions.

## Options

| Option | Effect |
| --- | --- |
| `--static-only` | Skip the Defender call on any platform. |
| `--require-defender` | Require a clear Defender result even on platforms without integration. |
| `--strict` | Fail on any finding, broken link or incomplete scan. |
| `--match NAME` | Treat each supplied directory as a parent. Scan its immediate, nonhidden subfolders whose names contain NAME. |
| `--json` | Print structured results. |
| `--json-out FILE` | Save a report outside the scanned folders. Use a dedicated output file. |
| `--max-text-bytes N` | Default 10,000,000 bytes per text file. Zero disables this size check. |
| `--max-binary-bytes N` | Default 50,000,000 bytes per binary file or archive. |

For example, from the SkillCheck folder on Windows, save a report while checking two projects.

```powershell
python -I -S -B .\verify_external_skills.py --strict --json-out reports\audit.json "D:\Projects\one" "D:\Projects\two"
```

## Read the report

Start with coverage and the Defender result. Then review the findings in priority order. A reference in documentation can match the same rule as an executable instruction. Text locations use line and column numbers starting at 1. A path such as `bundle.zip!/src/tool.py` identifies a file inside an archive.

The displayed strict checks show how the results fare under the strict policy, even in ordinary mode. The combined result includes the requested Defender check. In JSON, see `static_strict_passed`, `defender`, `strict_passed` and `coverage`.

| Exit code | Meaning |
| --- | --- |
| 0 | The selected checks met their criteria. Review any findings before use. |
| 1 | Incomplete coverage, a failed Defender check, a rule flagged by the default policy, or a strict-mode failure. |
| 2 | Invalid arguments or no matching targets. |

The default policy flags installation or update instructions, possible prompt injection, remote code links, unusual Unicode, archive path traversal, executable files, object arrays and risky Git hooks or settings. Priority labels guide human review independently of this policy.

## Scope and privacy

- Skills and repositories are inspected on disk. Git history is outside the content scan. Git hooks and configuration get separate checks.
- ZIP-family archives support stored and deflated members. Nested archives are skipped. Limits include 4,096 entries and 100 MB expanded per archive, 25,000 entries and 500 MB expanded across archives per target, and 100,000 paths per target. Extra safeguards limit Python parsing and report growth. Skipped checks prevent a pass.
- Results sample repeated matches. Binary checks look for selected indicators. The tool cannot verify every file format or predict runtime behavior.
- Keep reports private. They omit source excerpts, full target paths and raw Defender logs, but can still contain repository and file names, hostnames, code identifiers and security findings. See [SECURITY.md](SECURITY.md).

## Tests

Run the local tests with `python -I -S -B test_verify_external_skills.py` or use `python3` on macOS and Linux. The suite uses temporary files and simulated Defender results. To also check coverage on your own projects, append `--repositories PATH [PATH ...]` with actual folder paths. A passing coverage test can still report strict findings.

This repository's `.gitignore` allows only the listed release files by default. Update that list deliberately when adding source or documentation.

## License

Copyright (c) 2026 bitJackLabs. SkillCheck is source-available under the [MIT + No Capture License 1.1](LICENSE).
