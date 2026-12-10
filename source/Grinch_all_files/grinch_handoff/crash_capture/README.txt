Crash capture for The Grinch (intermittent crashes)
1) Past crashes: paste get_grinch_crash_log.ps1.txt into PowerShell. It writes grinch_crashes.txt to the Desktop with faulting module, exception code and offset for each recorded crash (last night's should be there if Windows recorded it). Attach that file.
2) Future crashes: double click Grinch_enable_crash_dumps.reg (accept the prompt, needs admin). After the next crash, attach the newest .dmp file from %LOCALAPPDATA%\CrashDumps (paste that path into File Explorer). Keep dumps under 30 MB. Double click Grinch_disable_crash_dumps.reg to undo.
Note: if the game has its own crash handler Windows may record nothing; say so if both are empty.
