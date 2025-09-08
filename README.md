# Salesforce Aura Enumerator - Burp Suite Extension

## Overview
This Burp Suite extension automates the enumeration of Salesforce objects through the Aura endpoint. It identifies accessible API objects and tests each one for data access, helping security researchers identify potential misconfigurations and data exposure in Salesforce Communities/Experience Cloud.

## Features
- **Automatic API Object Discovery**: Retrieves all available API objects using the `getConfigData` method
- **Batch Object Enumeration**: Tests each discovered object for accessibility
- **Visual Results Table**: Color-coded status codes for quick identification of accessible objects
- **Request/Response Viewer**: Integrated split-pane view for analyzing HTTP transactions
- **Table Sorting**: Click column headers to sort by any field (content length, status code, etc.)
- **Content Length Filtering**: Filter results by response size ranges
- **Request Rate Control**: Configurable requests per second (1-10)
- **Scan Control**: Start/stop functionality for long enumerations
- **Export Functionality**: Export results to CSV for reporting
- **Real-time Logging**: Monitor the enumeration process with detailed logs
- **Context Menu Integration**: Right-click functionality in Burp Repeater

## Installation

### Prerequisites
- Burp Suite Professional or Community Edition
- Java 11 or higher
- Burp Suite Montoya API (included with Burp Suite 2023.1+)

### Building from Source
1. Navigate to the extension directory
2. Run the build script:
   ```
   build.bat
   ```
3. The JAR file will be created: `SalesforceAuraEnumerator.jar`

### Loading in Burp Suite
1. Open Burp Suite
2. Go to the **Extensions** tab
3. Click **Add**
4. Select **Extension type**: Java
5. Click **Select file** and choose `SalesforceAuraEnumerator.jar`
6. Click **Next** to load the extension

## Usage

### Method 1: From Repeater Tab
1. Send a Salesforce Aura request to Repeater
2. Right-click on the request
3. Select **"Enumerate Salesforce Objects"**
4. The extension will automatically:
   - Replace the message parameter with the getConfigData payload
   - Parse the response for API objects
   - Test each object individually
   - Display results in the extension tab

### Method 2: Manual Selection
1. In Repeater, select the text in the `message` parameter
2. Right-click on the selection
3. Choose **"Enumerate Salesforce Objects"**

### Interface Features

#### Request/Response Viewer
- **Select any row** in the results table to view the complete HTTP transaction
- **Split-pane layout**: Request on left, response on right
- **Resizable panes**: Drag dividers to adjust view sizes
- **Copy functionality**: Copy raw requests to clipboard

#### Table Sorting
- **Click column headers** to sort results
- **Content Length**: First click = highest first, second click = lowest first
- **All columns sortable**: Status code, response time, object name, etc.

#### Filtering and Controls
- **Content Length Filter**: Set min/max byte ranges to filter results
- **Request Rate**: Configure 1-10 requests per second
- **Stop Scan**: Halt enumeration at any time
- **Export Results**: Save filtered results to CSV

### Understanding the Results

#### Status Codes
- **200 (Green)**: Object is accessible, data can be retrieved
- **401 (Light Red)**: Unauthorized access
- **403 (Light Red)**: Forbidden - access denied
- **404 (Light Red)**: Object not found
- **500+ (Orange)**: Server error

#### Important Objects to Check
- **User**: May contain PII (names, emails, phone numbers)
- **Account**: Business account information
- **Contact**: Contact details
- **Document/Attachment**: File access
- **Case**: Support ticket information
- **Lead**: Sales lead data
- **Custom Objects**: Organization-specific data

## Security Considerations

### What This Tests
- Guest user permissions on Salesforce objects
- Misconfigured Object-Level Security (OLS)
- Exposed API endpoints
- Data accessibility without authentication

### Common Vulnerabilities Found
1. **Public Read on External Objects**: Objects with external sharing set to "Public Read"
2. **Guest User Access**: Excessive permissions granted to unauthenticated users
3. **Custom Object Exposure**: Organization-specific objects accessible without auth
4. **PII Leakage**: Personal information accessible through User/Contact objects

## Technical Details

### Payloads Used

#### Configuration Discovery
```json
{
  "actions": [{
    "id": "123;a",
    "descriptor": "serviceComponent://ui.force.components.controllers.hostConfig.HostConfigController/ACTION$getConfigData",
    "callingDescriptor": "UNKNOWN",
    "params": {}
  }]
}
```

#### Object Enumeration
```json
{
  "actions": [{
    "id": "123;a",
    "descriptor": "serviceComponent://ui.force.components.controllers.lists.selectableListDataProvider.SelectableListDataProviderController/ACTION$getItems",
    "callingDescriptor": "UNKNOWN",
    "params": {
      "entityNameOrId": "{OBJECT_NAME}",
      "layoutType": "FULL",
      "pageSize": 100,
      "currentPage": 0,
      "useTimeout": false,
      "getCount": false,
      "enableRowActions": false
    }
  }]
}
```

## Reporting

When reporting findings:
1. **Verify the data is sensitive**: Ensure the exposed data is not intentionally public
2. **Document the impact**: Note what specific data is accessible
3. **Provide remediation steps**:
   - Review and restrict Guest User permissions
   - Implement proper Object-Level Security (OLS)
   - Set appropriate external sharing models
   - Enable Secure Guest User Record Access

## References
- [Salesforce Lightning Security - Enumerated.ie](https://www.enumerated.ie/index/salesforce)
- [Salesforce Security Best Practices](https://developer.salesforce.com/docs/atlas.en-us.securityImplGuide.meta/securityImplGuide/security_intro.htm)
- [Varonis - Salesforce Communities Research](https://www.varonis.com/blog/abusing-salesforce-communities)

## Troubleshooting

### Extension Not Loading
- Ensure you're using a compatible version of Burp Suite (2023.1+)
- Check Java version compatibility
- Verify the JAR file was built correctly

### No Objects Found
- Verify the request is to a valid Aura endpoint
- Check if the site requires authentication
- Ensure the `message` parameter is properly formatted

### Slow Performance
- Use the request rate control to reduce load
- Apply content length filters to focus on important results
- Use the stop scan feature to halt long enumerations

## Disclaimer
This tool is for authorized security testing only. Always ensure you have permission to test the target application. Unauthorized access to computer systems is illegal.

## Author
Created for Salesforce security research and penetration testing.

## Version
1.0 - Initial Release
