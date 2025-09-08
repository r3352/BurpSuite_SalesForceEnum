@echo off
echo Testing Simple Extension Build...
javac -cp "C:\Users\admin\Desktop\resources\interface" -d . SimpleTest.java
if %ERRORLEVEL% EQU 0 (
    echo Simple test compiled successfully!
    echo API is accessible.
) else (
    echo API not found or compilation error.
)
pause