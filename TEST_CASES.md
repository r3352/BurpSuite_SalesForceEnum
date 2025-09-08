# Test Cases for Salesforce Aura Enumerator

## Sample Test Request

Use this sample request structure in Burp Repeater to test the extension:

```
POST /s/sfsites/aura?r=1 HTTP/1.1
Host: example.force.com
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
Content-Length: [calculated]

message=%7B%22actions%22%3A%5B%5D%7D&aura.context=%7B%22mode%22%3A%22PROD%22%2C%22fwuid%22%3A%22test%22%2C%22app%22%3A%22siteforce%3AcommunityApp%22%7D&aura.pageURI=%2Fs%2F&aura.token=undefined
```

## Expected Behavior

### Step 1: Configuration Request
The extension should replace the message parameter with:
```
%7b%22actions%22%3a%5b%7b%22id%22%3a%22123%3ba%22%2c%22descriptor%22%3a%22serviceComponent%3a%2f%2fui.force.components.controllers.hostConfig.HostConfigController%2fACTION%24getConfigData%22%2c%22callingDescriptor%22%3a%22UNKNOWN%22%2c%22params%22%3a%7b%7d%7d%5d%7d
```

### Step 2: Parse Response
Look for `apiNamesToKeyPrefixes` in the response containing objects like:
- User
- Account
- Contact
- Lead
- Case
- Document
- Custom objects (ending with __c)

### Step 3: Object Enumeration
For each object, the extension sends a request with:
```
%7b%22actions%22%3a%5b%7b%22id%22%3a%22123%3ba%22%2c%22descriptor%22%3a%22serviceComponent%3a%2f%2fui.force.components.controllers.lists.selectableListDataProvider.SelectableListDataProviderController%2fACTION%24getItems%22%2c%22callingDescriptor%22%3a%22UNKNOWN%22%2c%22params%22%3a%7b%22entityNameOrId%22%3a%22[OBJECT_NAME]%22%2c%22layoutType%22%3a%22FULL%22%2c%22pageSize%22%3a100%2c%22currentPage%22%3a0%2c%22useTimeout%22%3afalse%2c%22getCount%22%3afalse%2c%22enableRowActions%22%3afalse%7d%7d%5d%7d
```

## Test Scenarios

### Scenario 1: Guest User Access
- Token: `undefined`
- Expected: Some objects may return 200, others 401/403

### Scenario 2: Authenticated User
- Token: Valid JWT token
- Expected: More objects accessible

### Scenario 3: No Aura Endpoint
- Test on non-Salesforce site
- Expected: Error handling, graceful failure

### Scenario 4: Rate Limited
- Run multiple times quickly
- Expected: Handle 429 responses appropriately

## Validation Points

1. **UI Updates**
   - Progress bar shows progress
   - Status label updates with current object
   - Results appear in table

2. **Color Coding**
   - 200 responses highlighted green
   - 4xx responses highlighted red
   - 5xx responses highlighted orange

3. **Export Function**
   - CSV export contains all columns
   - File saves successfully
   - Data formatted correctly

4. **Error Handling**
   - Network errors logged
   - JSON parsing errors handled
   - Missing parameters handled

## Common Issues and Solutions

### Issue: No objects found
**Solution**: Check response format, may need to update JSON parsing

### Issue: All requests return 401
**Solution**: Site may require authentication, test with valid session

### Issue: Extension not appearing in context menu
**Solution**: Ensure extension loaded successfully, check Burp logs

### Issue: Requests timing out
**Solution**: Increase timeout, reduce thread pool size

## Debug Mode

To enable verbose logging, modify the code:
```java
private static final boolean DEBUG = true;
```

This will output:
- Raw requests
- Raw responses
- Parsing steps
- Error stack traces