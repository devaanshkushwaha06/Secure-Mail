@echo off
title SecureMail Cryptosystem
echo ========================================================
echo Starting SecureMail (End-to-End Cryptography Suite)
echo ========================================================
echo.

:: Check if Python is installed
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python is not found on your system!
    echo Please download and install Python 3.10+ from https://www.python.org/
    echo IMPORTANT: Make sure to check the box "Add python.exe to PATH".
    echo.
    pause
    exit /b 1
)

echo [1/2] Installing / verifying required libraries...
pip install -r requirements.txt

echo.
echo [2/2] Launching SecureMail Web Server...
echo The application will automatically open in your browser at http://127.0.0.1:5000/
echo.
echo (Keep this terminal window open while using the app. Press Ctrl+C to stop).
echo.
python app.py
pause
