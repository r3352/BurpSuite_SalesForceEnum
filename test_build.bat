@echo off
echo Testing Salesforce Aura Enumerator Build...
echo.

:: Set the path to Burp Suite API JAR
set BURP_API=C:\Users\admin\Desktop\resources\interface

:: Clean previous build
if exist build rmdir /s /q build
if exist SalesforceAuraEnumerator.jar del SalesforceAuraEnumerator.jar

:: Create build directory
mkdir build

:: Compile the extension with verbose output
echo Compiling with Java 11 compatibility...
javac -cp "%BURP_API%" -d build -source 11 -target 11 -Xlint:unchecked SalesforceAuraEnumerator.java

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo === COMPILATION FAILED ===
    echo Please check the error messages above.
    pause
    exit /b 1
)

echo.
echo Compilation successful!
echo.

:: Create JAR file
echo Creating JAR file...
cd build
jar cf ..\SalesforceAuraEnumerator.jar burp\*.class
cd ..

if exist SalesforceAuraEnumerator.jar (
    echo.
    echo === BUILD SUCCESSFUL ===
    echo JAR file created: SalesforceAuraEnumerator.jar
    echo Size: 
    for %%A in (SalesforceAuraEnumerator.jar) do echo %%~zA bytes
    echo.
    echo To load in Burp Suite:
    echo 1. Open Burp Suite
    echo 2. Go to Extensions tab
    echo 3. Click "Add"
    echo 4. Extension type: Java
    echo 5. Select file: %cd%\SalesforceAuraEnumerator.jar
    echo 6. Click "Next"
) else (
    echo.
    echo === JAR CREATION FAILED ===
)

pause