#!/bin/bash

echo "Building Salesforce Aura Enumerator Extension..."

# Set the path to Burp Suite API JAR (update this path based on your system)
BURP_API="/path/to/burp/api/interface"

# Create build directory
mkdir -p build

# Compile the extension
echo "Compiling Java files..."
javac -cp "$BURP_API" -d build SalesforceAuraEnumerator.java

if [ $? -ne 0 ]; then
    echo "Compilation failed!"
    exit 1
fi

# Create JAR file
echo "Creating JAR file..."
cd build
jar cf ../SalesforceAuraEnumerator.jar burp/*.class
cd ..

if [ $? -eq 0 ]; then
    echo "Build successful!"
    echo "JAR file created: SalesforceAuraEnumerator.jar"
    echo ""
    echo "To load in Burp Suite:"
    echo "1. Go to Extensions tab"
    echo "2. Click 'Add'"
    echo "3. Select the SalesforceAuraEnumerator.jar file"
else
    echo "Failed to create JAR file!"
    exit 1
fi