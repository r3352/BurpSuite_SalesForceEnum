@echo off
echo Building Salesforce Aura Enumerator Extension...

:: Set the path to Burp Suite API JAR (update this path based on your system)
set BURP_API=C:\Users\admin\Desktop\resources\interface

:: Create build directory
if not exist build mkdir build

:: Compile the extension
echo Compiling Java files...
javac -cp "%BURP_API%" -d build -source 11 -target 11 SalesforceAuraEnumerator.java

if %ERRORLEVEL% NEQ 0 (
    echo Compilation failed!
    pause
    exit /b 1
)

:: Create JAR file
echo Creating JAR file...
cd build
jar cf ..\SalesforceAuraEnumerator.jar burp\*.class
cd ..

if %ERRORLEVEL% EQU 0 (
    echo Build successful!
    echo JAR file created: SalesforceAuraEnumerator.jar
    echo.
    echo To load in Burp Suite:
    echo 1. Go to Extensions tab
    echo 2. Click "Add"
    echo 3. Select the SalesforceAuraEnumerator.jar file
) else (
    echo Failed to create JAR file!
)

pause