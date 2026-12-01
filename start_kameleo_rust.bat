@echo off
cd /d "%~dp0"
if exist "dist\Kameleo-Portable-Win64\Kameleo.exe" (
    start "" "dist\Kameleo-Portable-Win64\Kameleo.exe"
) else if exist "dist\KameleoLocal\Kameleo.exe" (
    start "" "dist\KameleoLocal\Kameleo.exe"
) else if exist "dist\Kameleo-AllInOne.exe" (
    start "" "dist\Kameleo-AllInOne.exe"
) else if exist "dist\Kameleo.exe" (
    start "" "dist\Kameleo.exe"
) else if exist "target\release\Kameleo.exe" (
    start "" "target\release\Kameleo.exe"
) else (
    echo Kameleo.exe not found. Run: cargo build --release --workspace
    pause
)
