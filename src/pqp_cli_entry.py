#!/usr/bin/env python3
"""
Dedicated Console-Subsystem Entrypoint (`pqp-cli.exe` / `pqp-cli`).
On Windows, `PQP_Vault_Desktop.exe` uses `WINDOWS_GUI` (`console=False`) so double-clicking
never flashes a black console window, while `pqp-cli.exe` uses `WINDOWS_CUI` (`console=True`)
sharing the exact same `_internal` library directory for clean PowerShell / CMD / CI piping.
"""
import sys
from pqp_enterprise_desktop import cli_main

if __name__ == "__main__":
    if len(sys.argv) == 1:
        cli_main(["--help"])
    else:
        cli_main()
