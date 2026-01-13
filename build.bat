@echo off
echo Building Vaultic...
echo.

REM Install dependencies if needed
pip install -r requirements.txt

echo.
echo Creating executable...
pyinstaller --onefile --windowed --name "Vaultic" --icon=NONE vaultic.py

echo.
echo Build complete!
echo Executable is in: dist\Vaultic.exe
pause
