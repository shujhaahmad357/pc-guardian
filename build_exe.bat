@echo off
cd /d "%~dp0"
echo Installing build tools. This can take a few minutes...
py -3.12 -m pip install --upgrade pyinstaller pywebview psutil ollama watchdog pystray pillow || goto fail
py -3.12 -m PyInstaller --noconfirm --clean --onefile --noconsole --name PCGuardian --icon logo.ico --hidden-import agent --hidden-import store --hidden-import pystray._win32 --collect-all webview agent_glass.py || goto fail
echo.
echo Done. Your app is here: %~dp0dist\PCGuardian.exe
pause
exit /b 0
:fail
echo.
echo Build failed. Send a screenshot of this window.
pause
