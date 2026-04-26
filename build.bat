@echo off
REM Скрипт сборки для Windows
echo Сборка RC5 CLI утилиты...
gcc -Wall -Wextra -O2 -std=c99 -o rc5.exe rc5_cli.c
if %ERRORLEVEL% EQU 0 (
    echo Успешно собрано: rc5.exe
) else (
    echo Ошибка при сборке!
    exit /b 1
)

