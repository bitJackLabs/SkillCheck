@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem SPDX-License-Identifier: LicenseRef-MITNC-1.1
rem Open the command builder without relying on a Windows .pyw association.
if not exist "%~dp0SkillCheck.pyw" goto missing
if not exist "%~dp0verify_external_skills.py" goto missing

set "runtime=%SystemRoot%\py.exe"
if not exist "%runtime%" for %%P in (py.exe) do set "runtime=%%~$PATH:P"
set "version=-3"
if not defined runtime (
    for %%P in (python.exe) do set "runtime=%%~$PATH:P"
    set "version="
)
if not defined runtime goto python_error
"%runtime%" %version% -I -S -B -c "import subprocess, sys, tkinter; sys.version_info >= (3, 10) or sys.exit(1); subprocess.Popen([sys.executable, '-I', '-S', '-B', sys.argv[1]], creationflags=subprocess.CREATE_NO_WINDOW)" "%~dp0SkillCheck.pyw"
if errorlevel 1 goto python_error
exit /b 0

:missing
echo Keep this launcher, SkillCheck.pyw and verify_external_skills.py together in the same folder.
pause
exit /b 1

:python_error
echo SkillCheck needs Python 3.10 or newer with Tkinter. See README.md for help.
pause
exit /b 1
