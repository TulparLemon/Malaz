@echo off
REM ============================================================
REM  Malaz - Explorer-Kontextmenue eintragen (portable)
REM ------------------------------------------------------------
REM  Empfohlener Weg: 1-Klick-Schalter in Malaz unter Optionen ->
REM  "Windows-Explorer-Rechtsklick" (inkl. automatischer Pfad- und
REM  Sprachpruefung, ohne Adminrechte).
REM
REM  Dieses Skript setzt dieselben HKCU-Eintraege fuer Dateien
REM  und Ordner (MultiSelectModel=Single, --quick-scan --).
REM  Vorbedingung: Malaz.exe muss auf einem lokalen, reparse-
REM  und junction-freien Pfad ohne Sonderzeichen (&, %, ,) liegen.
REM
REM  Fuer Portable-Nutzung: dieses Skript ZUSAMMEN MIT Malaz.exe
REM  in einen lokalen Ordner kopieren und dort ausfuehren.
REM
REM  Entfernen: unregister_explorer_menu.bat
REM ============================================================
setlocal enableextensions

REM -- Malaz.exe suchen: zuerst neben dem Skript (Portable), dann dist\.
set "EXE=%~dp0Malaz.exe"
if not exist "%EXE%" set "EXE=%~dp0..\dist\Malaz-Standalone\Malaz.exe"
if not exist "%EXE%" set "EXE=%~dp0..\dist\Malaz.exe"
if not exist "%EXE%" (
    echo [!] Malaz.exe nicht gefunden.
    echo     Entweder neben dieses Skript legen oder erst mit
    echo     scripts\build_nuitka.bat bauen.
    pause
    exit /b 1
)

REM Netzwerk-/UNC-Pfade ablehnen.
if "%EXE:~0,2%"=="\\" (
    echo [!] Netzwerk- oder UNC-Pfade sind fuer das Kontextmenue nicht zulaessig.
    echo     Bitte Malaz.exe in einen lokalen Ordner kopieren.
    pause
    exit /b 1
)

REM cmd kann '&' oder ',' in Variablen innerhalb gemischter Quoting-Zustaende
REM bzw. Icon-Strings ("<pfad>,0") nicht sicher durchreichen.
if not "%EXE:&=%"=="%EXE%" (
    echo [!] Der Pfad enthaelt ein '^&' ^(z.B. "Tools ^& More"^).
    echo     Bitte den Ordner ohne Sonderzeichen umbenennen und erneut versuchen.
    pause
    exit /b 1
)
if not "%EXE:,=%"=="%EXE%" (
    echo [!] Der Pfad enthaelt ein Komma ^(','^).
    echo     Bitte den Ordner ohne Komma umbenennen und erneut versuchen.
    pause
    exit /b 1
)

echo [*] Registriere Kontextmenue fuer: %EXE%

REM -- Dateien: Rechtsklick auf jede beliebige Datei -------------------
reg add "HKCU\Software\Classes\*\shell\MalazScan" /ve /t REG_SZ /d "Mit Malaz pruefen" /f >nul || goto :fail
reg add "HKCU\Software\Classes\*\shell\MalazScan" /v "Icon" /t REG_SZ /d "%EXE%,0" /f >nul || goto :fail
reg add "HKCU\Software\Classes\*\shell\MalazScan" /v "MultiSelectModel" /t REG_SZ /d "Single" /f >nul || goto :fail
reg add "HKCU\Software\Classes\*\shell\MalazScan\command" /ve /t REG_SZ /d "\"%EXE%\" --quick-scan -- \"%%1\"" /f >nul || goto :fail

REM -- Ordner: Rechtsklick auf einen Ordner scannt seinen Inhalt -------
reg add "HKCU\Software\Classes\Directory\shell\MalazScan" /ve /t REG_SZ /d "Mit Malaz pruefen" /f >nul || goto :fail
reg add "HKCU\Software\Classes\Directory\shell\MalazScan" /v "Icon" /t REG_SZ /d "%EXE%,0" /f >nul || goto :fail
reg add "HKCU\Software\Classes\Directory\shell\MalazScan" /v "MultiSelectModel" /t REG_SZ /d "Single" /f >nul || goto :fail
reg add "HKCU\Software\Classes\Directory\shell\MalazScan\command" /ve /t REG_SZ /d "\"%EXE%\" --quick-scan -- \"%%V\"" /f >nul || goto :fail

echo.
echo [OK] Eingetragen. Rechtsklick auf eine Datei oder einen Ordner
echo      zeigt jetzt "Mit Malaz pruefen" (unter Windows 11 unter
echo      "Weitere Optionen anzeigen" bzw. Shift + Rechtsklick) und
echo      oeffnet das kompakte Malaz-Schnellscan-Popup.
echo      Entfernen: unregister_explorer_menu.bat oder in Malaz -> Optionen.
pause
exit /b 0

:fail
echo [!] Registry-Eintrag fehlgeschlagen.
pause
exit /b 1
