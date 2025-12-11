for /f "tokens=5 delims=\ " %A in ('reg query "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services"') do @echo Service: %A & sc sdshow %A & echo.

