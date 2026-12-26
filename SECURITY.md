# Security

## Reporting a problem

If you find a security issue in SkillCheck, use GitHub's private **Report a vulnerability** option when available. Otherwise, ask the maintainer for a private contact method in an issue. Keep the vulnerability details private until a safe reporting channel is available.

Include the SkillCheck revision, Python version, operating system, selected flags and a minimal harmless example. Describe the expected result and what happened. Leave out credentials, original repositories, unedited reports, personal paths and live malware.

## Safe use

Keep the scanner in a trusted folder. Use an isolated Python interpreter as shown in the [README](README.md). Scan a stable local copy. A project that changes during inspection can invalidate results. Use a normal account for the command builder and static-only scans. For Microsoft's Defender command, use an administrator PowerShell window only after checking that the interpreter, scanner and report destination are trusted. Never run a copy of SkillCheck supplied inside the project under inspection. Review the generated command before pasting it.

SkillCheck reads files and reports indicators. It does not provide a sandbox for opening or running the files afterward. Before sharing results, check file names, hostnames and identifiers for private information. On Windows, review Defender's cloud and sample submission settings before scanning confidential material.
