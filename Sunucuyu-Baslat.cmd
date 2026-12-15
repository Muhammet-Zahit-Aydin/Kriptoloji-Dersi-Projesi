@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
title Kriptoloji Sunucusu

pushd "%~dp0" || exit /b 1

rem Projedeki taşınabilir JDK'ya öncelik ver, ardından sistem kurulumlarına bak.
set "JDK_BIN="
for /d %%D in ("tmp\jdk-25*") do if not defined JDK_BIN call :selectJdk "%%~fD\bin"
if not defined JDK_BIN if defined JAVA_HOME call :selectJdk "%JAVA_HOME%\bin"
if not defined JDK_BIN for /f "delims=" %%J in ('where.exe javac.exe 2^>nul') do if not defined JDK_BIN call :selectJdk "%%~dpJ"

if not defined JDK_BIN (
    echo JDK 25 bulunamadi. JDK 25 kurun veya tasinabilir JDK'yi tmp klasorune cikarin.
    goto :failed
)

echo Uygulama JDK 25 ile derleniyor...
"%JDK_BIN%\javac.exe" --release 25 -encoding UTF-8 -d out common\*.java common\crypto\*.java common\metrics\*.java server\*.java client1\*.java client2\*.java
if errorlevel 1 goto :failed

echo Sunucu TCP 5000 portunda baslatiliyor. Durdurmak icin Ctrl+C tuslarina basin.
"%JDK_BIN%\java.exe" -Djava.net.preferIPv4Stack=true -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -cp out server.Server
set "SERVER_EXIT=%ERRORLEVEL%"

popd
echo Sunucu kapandi.
pause
exit /b %SERVER_EXIT%

:failed
popd
pause
exit /b 1

:selectJdk
if not exist "%~1\java.exe" exit /b
if not exist "%~1\javac.exe" exit /b
for /f "tokens=1,2 delims=. " %%A in ('call "%~1\javac.exe" -version 2^>nul') do (
    if /i "%%A"=="javac" if "%%B"=="25" set "JDK_BIN=%~1"
)
exit /b
