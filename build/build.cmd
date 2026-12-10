@echo off
setlocal

THISSCRIPTDIRECTORY=%~dp0

pwsh -ExecutionPolicy ByPass -NoProfile -file "%THISSCRIPTDIRECTORY%build.ps1"
exit /b %ERRORLEVEL%