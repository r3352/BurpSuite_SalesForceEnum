package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.contextmenu.*;
import burp.api.montoya.utilities.json.*;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableCellRenderer;
import java.awt.*;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class SalesforceAuraEnumerator implements BurpExtension {
    private MontoyaApi api;
    private JPanel mainPanel;
    private JTable resultsTable;
    private DefaultTableModel tableModel;
    private JTextArea logArea;
    private JProgressBar progressBar;
    private JLabel statusLabel;
    private ExecutorService executor;
    
    // New UI components for filtering and viewing
    private JTextField contentLengthMinField;
    private JTextField contentLengthMaxField;
    private JTextField requestsPerSecField;
    private JButton filterButton;
    private JButton stopScanButton;
    private JTextArea requestViewArea;
    private JDialog requestViewDialog;
    
    // Store request and response data for viewing and scan control
    private Map<String, String> objectRequestMap;
    private Map<String, String> objectResponseMap;
    private volatile boolean scanStopped = false;
    
    // Request/Response viewer components
    private JTextArea requestTextArea;
    private JTextArea responseTextArea;
    private JSplitPane requestResponseSplitPane;
    
    private static final String EXTENSION_NAME = "Salesforce Aura Enumerator";
    private static final String VERSION = "1.0";
    
    // Payload templates
    private static final String CONFIG_PAYLOAD = "{\"actions\":[{\"id\":\"123;a\",\"descriptor\":\"serviceComponent://ui.force.components.controllers.hostConfig.HostConfigController/ACTION$getConfigData\",\"callingDescriptor\":\"UNKNOWN\",\"params\":{}}]}";
    private static final String OBJECT_PAYLOAD_TEMPLATE = "{\"actions\":[{\"id\":\"123;a\",\"descriptor\":\"serviceComponent://ui.force.components.controllers.lists.selectableListDataProvider.SelectableListDataProviderController/ACTION$getItems\",\"callingDescriptor\":\"UNKNOWN\",\"params\":{\"entityNameOrId\":\"%s\",\"layoutType\":\"FULL\",\"pageSize\":100,\"currentPage\":0,\"useTimeout\":false,\"getCount\":false,\"enableRowActions\":false}}]}";

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.executor = Executors.newFixedThreadPool(10);
        this.objectRequestMap = new HashMap<>();
        this.objectResponseMap = new HashMap<>();
        
        api.extension().setName(EXTENSION_NAME);
        
        // Create UI
        createUI();
        
        // Register context menu
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                List<Component> menuItems = new ArrayList<>();
                
                // Handle different context types
                if (event instanceof MessageEditorHttpRequestResponse) {
                    MessageEditorHttpRequestResponse messageEditor = (MessageEditorHttpRequestResponse) event;
                    
                    JMenuItem menuItem = new JMenuItem("Enumerate Salesforce Objects");
                    menuItem.addActionListener(e -> {
                        processRequest(messageEditor.requestResponse(), messageEditor.selectionContext());
                    });
                    menuItems.add(menuItem);
                    
                } else {
                    // Handle generic context - this should catch Repeater and other contexts
                    Optional<MessageEditorHttpRequestResponse> messageEditor = event.messageEditorRequestResponse();
                    if (messageEditor.isPresent()) {
                        JMenuItem menuItem = new JMenuItem("Enumerate Salesforce Objects");
                        menuItem.addActionListener(e -> {
                            processRequest(messageEditor.get().requestResponse(), messageEditor.get().selectionContext());
                        });
                        menuItems.add(menuItem);
                    } else {
                        // Try selected request responses as fallback
                        List<HttpRequestResponse> selectedRequests = event.selectedRequestResponses();
                        if (!selectedRequests.isEmpty()) {
                            JMenuItem menuItem = new JMenuItem("Enumerate Salesforce Objects");
                            menuItem.addActionListener(e -> {
                                processRequest(selectedRequests.get(0), null);
                            });
                            menuItems.add(menuItem);
                        }
                    }
                }
                
                return menuItems;
            }
        });
        
        // Add extension tab
        api.userInterface().registerSuiteTab(EXTENSION_NAME, mainPanel);
        
        api.logging().logToOutput("Salesforce Aura Enumerator loaded successfully!");
        api.logging().logToOutput("Right-click on a request in Repeater and select 'Enumerate Salesforce Objects'");
    }
    
    private void createUI() {
        mainPanel = new JPanel(new BorderLayout());
        
        // Header panel
        JPanel headerPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JLabel titleLabel = new JLabel(EXTENSION_NAME + " v" + VERSION);
        titleLabel.setFont(new Font("Arial", Font.BOLD, 16));
        headerPanel.add(titleLabel);
        
        // Control panel
        JPanel controlPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        
        // First row of controls
        JButton clearButton = new JButton("Clear Results");
        clearButton.addActionListener(e -> clearResults());
        controlPanel.add(clearButton);
        
        JButton exportButton = new JButton("Export Results");
        exportButton.addActionListener(e -> exportResults());
        controlPanel.add(exportButton);
        
        stopScanButton = new JButton("Stop Scan");
        stopScanButton.addActionListener(e -> stopScan());
        stopScanButton.setEnabled(false);
        controlPanel.add(stopScanButton);
        
        // Request rate control
        controlPanel.add(new JLabel("Requests/sec:"));
        requestsPerSecField = new JTextField("2", 3);
        requestsPerSecField.setToolTipText("Number of requests per second (1-10)");
        controlPanel.add(requestsPerSecField);
        
        // Content length filter
        controlPanel.add(new JLabel("Content Length - Min:"));
        contentLengthMinField = new JTextField("0", 5);
        contentLengthMinField.setToolTipText("Minimum content length to display");
        controlPanel.add(contentLengthMinField);
        
        controlPanel.add(new JLabel("Max:"));
        contentLengthMaxField = new JTextField("999999", 6);
        contentLengthMaxField.setToolTipText("Maximum content length to display");
        controlPanel.add(contentLengthMaxField);
        
        filterButton = new JButton("Apply Filter");
        filterButton.addActionListener(e -> applyContentLengthFilter());
        controlPanel.add(filterButton);
        
        statusLabel = new JLabel("Ready");
        controlPanel.add(statusLabel);
        
        progressBar = new JProgressBar();
        progressBar.setStringPainted(true);
        controlPanel.add(progressBar);
        
        // Results table
        String[] columnNames = {"#", "Object Name", "Status Code", "Content Length", "Response Time (ms)", "Notes", "View Request"};
        tableModel = new DefaultTableModel(columnNames, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        
        resultsTable = new JTable(tableModel) {
            @Override
            public Component prepareRenderer(TableCellRenderer renderer, int row, int column) {
                Component c = super.prepareRenderer(renderer, row, column);
                if (column == 2) { // Status Code column
                    int statusCode = (int) getValueAt(row, 2);
                    if (statusCode == 200) {
                        c.setBackground(new Color(144, 238, 144)); // Light green
                    } else if (statusCode >= 400 && statusCode < 500) {
                        c.setBackground(new Color(255, 182, 193)); // Light red
                    } else if (statusCode >= 500) {
                        c.setBackground(new Color(255, 140, 0)); // Orange
                    } else {
                        c.setBackground(Color.WHITE);
                    }
                } else {
                    c.setBackground(Color.WHITE);
                }
                return c;
            }
        };
        
        // Enable table sorting
        resultsTable.setAutoCreateRowSorter(true);
        
        // Customize the row sorter to handle different data types properly
        javax.swing.table.TableRowSorter<DefaultTableModel> sorter = new javax.swing.table.TableRowSorter<>(tableModel);
        resultsTable.setRowSorter(sorter);
        
        // Set custom comparators for numeric columns
        sorter.setComparator(0, new java.util.Comparator<Object>() { // Index column
            @Override
            public int compare(Object o1, Object o2) {
                return Integer.compare((Integer)o1, (Integer)o2);
            }
        });
        
        sorter.setComparator(2, new java.util.Comparator<Object>() { // Status Code column
            @Override
            public int compare(Object o1, Object o2) {
                return Integer.compare((Integer)o1, (Integer)o2);
            }
        });
        
        sorter.setComparator(3, new java.util.Comparator<Object>() { // Content Length column
            @Override
            public int compare(Object o1, Object o2) {
                return Integer.compare((Integer)o1, (Integer)o2);
            }
        });
        
        sorter.setComparator(4, new java.util.Comparator<Object>() { // Response Time column
            @Override
            public int compare(Object o1, Object o2) {
                return Long.compare((Long)o1, (Long)o2);
            }
        });
        
        resultsTable.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);
        
        // Add tooltip to table header to indicate sorting capability
        resultsTable.getTableHeader().setToolTipText("Click column headers to sort data");
        
        // Make the headers more prominent
        resultsTable.getTableHeader().setFont(new Font("Arial", Font.BOLD, 12));
        
        // Add mouse click listener for "View Request" column
        resultsTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent evt) {
                int viewRow = resultsTable.rowAtPoint(evt.getPoint());
                int col = resultsTable.columnAtPoint(evt.getPoint());
                
                // Check if clicked on "View Request" column (last column)
                if (col == tableModel.getColumnCount() - 1 && viewRow >= 0) {
                    // Convert view row to model row to handle sorting
                    int modelRow = resultsTable.convertRowIndexToModel(viewRow);
                    String objectName = (String) tableModel.getValueAt(modelRow, 1);
                    showRequestDialog(objectName);
                }
            }
        });
        
        // Add selection listener to show request/response when row is selected
        resultsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int selectedRow = resultsTable.getSelectedRow();
                if (selectedRow >= 0) {
                    // Convert view row to model row to handle sorting
                    int modelRow = resultsTable.convertRowIndexToModel(selectedRow);
                    String objectName = (String) tableModel.getValueAt(modelRow, 1);
                    displayRequestResponse(objectName);
                } else {
                    // Clear the viewer when no row is selected
                    clearRequestResponseViewer();
                }
            }
        });
        
        JScrollPane tableScrollPane = new JScrollPane(resultsTable);
        
        // Create request/response viewer
        createRequestResponseViewer();
        
        // Log area
        logArea = new JTextArea(6, 80);
        logArea.setEditable(false);
        logArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        JScrollPane logScrollPane = new JScrollPane(logArea);
        logScrollPane.setBorder(BorderFactory.createTitledBorder("Log"));
        
        // Main content split pane: table on top, request/response viewer in middle, log at bottom
        JSplitPane mainSplitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScrollPane, requestResponseSplitPane);
        mainSplitPane.setDividerLocation(300);
        mainSplitPane.setResizeWeight(0.4);
        
        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, mainSplitPane, logScrollPane);
        splitPane.setDividerLocation(500);
        splitPane.setResizeWeight(0.8);
        
        // Add components to main panel
        JPanel topPanel = new JPanel(new BorderLayout());
        topPanel.add(headerPanel, BorderLayout.NORTH);
        topPanel.add(controlPanel, BorderLayout.SOUTH);
        
        mainPanel.add(topPanel, BorderLayout.NORTH);
        mainPanel.add(splitPane, BorderLayout.CENTER);
    }
    
    private void processRequest(HttpRequestResponse requestResponse, MessageEditorHttpRequestResponse.SelectionContext selection) {
        SwingUtilities.invokeLater(() -> {
            clearResults();
            statusLabel.setText("Processing...");
            progressBar.setIndeterminate(true);
            stopScanButton.setEnabled(true);
            scanStopped = false;
        });
        
        executor.submit(() -> {
            try {
                HttpRequest request = requestResponse.request();
                HttpService service = request.httpService();
                
                log("Starting Salesforce enumeration for: " + service.host());
                log("Original request path: " + request.path());
                
                // Step 1: Get configuration data
                log("Step 1: Fetching configuration data...");
                HttpRequest configRequest = buildConfigRequest(request);
                HttpRequestResponse configResponse = api.http().sendRequest(configRequest);
                
                if (configResponse == null || configResponse.response() == null) {
                    log("Error: No response received for configuration request");
                    return;
                }
                
                // Parse API objects from response
                Set<String> apiObjects = parseApiObjects(configResponse.response());
                log("Found " + apiObjects.size() + " API objects");
                
                if (apiObjects.isEmpty()) {
                    log("No API objects found in response. Response might be using different format.");
                    log("Response preview: " + getResponsePreview(configResponse.response()));
                    return;
                }
                
                // Step 2: Enumerate each object
                log("Step 2: Enumerating objects...");
                SwingUtilities.invokeLater(() -> {
                    progressBar.setIndeterminate(false);
                    progressBar.setMaximum(apiObjects.size());
                    progressBar.setValue(0);
                });
                
                // Get request rate settings
                int requestsPerSec = getRequestsPerSecond();
                long delayMs = 1000 / Math.max(1, requestsPerSec);
                
                int index = 1;
                for (String objectName : apiObjects) {
                    // Check if scan was stopped
                    if (scanStopped) {
                        log("Scan stopped by user");
                        break;
                    }
                    
                    final int currentIndex = index;
                    SwingUtilities.invokeLater(() -> {
                        statusLabel.setText("Processing " + currentIndex + "/" + apiObjects.size() + ": " + objectName);
                        progressBar.setValue(currentIndex);
                    });
                    
                    processObject(request, objectName, currentIndex);
                    index++;
                    
                    // Rate-controlled delay
                    if (!scanStopped && index <= apiObjects.size()) {
                        Thread.sleep(delayMs);
                    }
                }
                
                log("Enumeration complete! Processed " + apiObjects.size() + " objects");
                
            } catch (Exception e) {
                log("Error during processing: " + e.getMessage());
                e.printStackTrace();
            } finally {
                SwingUtilities.invokeLater(() -> {
                    statusLabel.setText(scanStopped ? "Stopped" : "Complete");
                    progressBar.setValue(0);
                    progressBar.setIndeterminate(false);
                    stopScanButton.setEnabled(false);
                });
            }
        });
    }
    
    private HttpRequest buildConfigRequest(HttpRequest originalRequest) {
        try {
            // Get the body as string and decode it
            String body = originalRequest.bodyToString();
            Map<String, String> bodyParams = parseBodyParameters(body);
            
            // Replace the message parameter
            String encodedPayload = URLEncoder.encode(CONFIG_PAYLOAD, StandardCharsets.UTF_8.toString());
            bodyParams.put("message", encodedPayload);
            
            // Rebuild the body
            String newBody = buildBodyFromParams(bodyParams);
            
            // Create new request with updated body
            return originalRequest.withBody(newBody);
            
        } catch (Exception e) {
            log("Error building config request: " + e.getMessage());
            return originalRequest;
        }
    }
    
    private HttpRequest buildObjectRequest(HttpRequest originalRequest, String objectName) {
        try {
            String payload = String.format(OBJECT_PAYLOAD_TEMPLATE, objectName);
            String encodedPayload = URLEncoder.encode(payload, StandardCharsets.UTF_8.toString());
            
            // Get the body as string and decode it
            String body = originalRequest.bodyToString();
            Map<String, String> bodyParams = parseBodyParameters(body);
            
            // Replace the message parameter
            bodyParams.put("message", encodedPayload);
            
            // Rebuild the body
            String newBody = buildBodyFromParams(bodyParams);
            
            // Create new request with updated body
            return originalRequest.withBody(newBody);
            
        } catch (Exception e) {
            log("Error building object request for " + objectName + ": " + e.getMessage());
            return originalRequest;
        }
    }
    
    private Map<String, String> parseBodyParameters(String body) {
        Map<String, String> params = new LinkedHashMap<>();
        String[] pairs = body.split("&");
        for (String pair : pairs) {
            int idx = pair.indexOf("=");
            if (idx > 0) {
                String key = pair.substring(0, idx);
                String value = idx < pair.length() - 1 ? pair.substring(idx + 1) : "";
                params.put(key, value);
            }
        }
        return params;
    }
    
    private String buildBodyFromParams(Map<String, String> params) {
        StringBuilder body = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (!first) {
                body.append("&");
            }
            body.append(entry.getKey()).append("=").append(entry.getValue());
            first = false;
        }
        return body.toString();
    }
    
    private Set<String> parseApiObjects(HttpResponse response) {
        Set<String> objects = new LinkedHashSet<>();
        
        try {
            String responseBody = response.bodyToString();
            
            // Parse JSON response
            JsonNode jsonResponse = JsonNode.jsonNode(responseBody);
            
            if (jsonResponse.isObject()) {
                JsonObjectNode root = jsonResponse.asObject();
                
                // Navigate to actions[0].returnValue.apiNamesToKeyPrefixes
                JsonNode actions = root.get("actions");
                if (actions != null && actions.isArray()) {
                    JsonArrayNode actionsArray = actions.asArray();
                    if (actionsArray.asList().size() > 0) {
                        JsonNode firstAction = actionsArray.get(0);
                        if (firstAction != null && firstAction.isObject()) {
                            JsonObjectNode actionObj = firstAction.asObject();
                            JsonNode returnValue = actionObj.get("returnValue");
                            if (returnValue != null && returnValue.isObject()) {
                                JsonObjectNode returnValueObj = returnValue.asObject();
                                JsonNode apiNames = returnValueObj.get("apiNamesToKeyPrefixes");
                                if (apiNames != null && apiNames.isObject()) {
                                    JsonObjectNode apiNamesObj = apiNames.asObject();
                                    
                                    // Extract all object names
                                    Map<String, JsonNode> apiNamesMap = apiNamesObj.asMap();
                                    for (Map.Entry<String, JsonNode> entry : apiNamesMap.entrySet()) {
                                        objects.add(entry.getKey());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            
        } catch (Exception e) {
            log("Error parsing API objects: " + e.getMessage());
        }
        
        return objects;
    }
    
    private void processObject(HttpRequest originalRequest, String objectName, int index) {
        try {
            long startTime = System.currentTimeMillis();
            
            HttpRequest objectRequest = buildObjectRequest(originalRequest, objectName);
            
            // Store the raw request for viewing
            objectRequestMap.put(objectName, objectRequest.toString());
            
            HttpRequestResponse response = api.http().sendRequest(objectRequest);
            
            long responseTime = System.currentTimeMillis() - startTime;
            
            if (response != null && response.response() != null) {
                // Store the response for viewing
                String responseData = "HTTP/" + response.response().httpVersion() + " " + 
                                    response.response().statusCode() + " " + 
                                    response.response().reasonPhrase() + "\n";
                
                // Add headers
                for (burp.api.montoya.http.message.HttpHeader header : response.response().headers()) {
                    responseData += header.name() + ": " + header.value() + "\n";
                }
                
                // Add body
                responseData += "\n" + response.response().bodyToString();
                objectResponseMap.put(objectName, responseData);
                int statusCode = response.response().statusCode();
                int contentLength = response.response().body().length();
                
                String notes = "";
                if (statusCode == 200) {
                    notes = "Success - Data accessible";
                } else if (statusCode == 401) {
                    notes = "Unauthorized";
                } else if (statusCode == 403) {
                    notes = "Forbidden - Access denied";
                } else if (statusCode == 404) {
                    notes = "Not found";
                } else if (statusCode >= 500) {
                    notes = "Server error";
                }
                
                // Add to table with "View" button
                final Object[] rowData = {index, objectName, statusCode, contentLength, Long.valueOf(responseTime), notes, "View"};
                SwingUtilities.invokeLater(() -> tableModel.addRow(rowData));
                
                // Log significant findings
                if (statusCode == 200 && contentLength > 1000) {
                    log("✓ " + objectName + " - Accessible with " + contentLength + " bytes of data");
                }
            } else {
                objectResponseMap.put(objectName, "No response received");
                final Object[] rowData = {index, objectName, 0, 0, Long.valueOf(0), "No response", "View"};
                SwingUtilities.invokeLater(() -> tableModel.addRow(rowData));
            }
            
        } catch (Exception e) {
            log("Error processing object " + objectName + ": " + e.getMessage());
            objectResponseMap.put(objectName, "Error: " + e.getMessage());
            final Object[] rowData = {index, objectName, 0, 0, Long.valueOf(0), "Error: " + e.getMessage(), "View"};
            SwingUtilities.invokeLater(() -> tableModel.addRow(rowData));
        }
    }
    
    private String getResponsePreview(HttpResponse response) {
        String body = response.bodyToString();
        if (body.length() > 500) {
            return body.substring(0, 500) + "...";
        }
        return body;
    }
    
    private void clearResults() {
        tableModel.setRowCount(0);
        logArea.setText("");
        statusLabel.setText("Ready");
        progressBar.setValue(0);
        objectRequestMap.clear();
        objectResponseMap.clear();
        scanStopped = false;
        clearRequestResponseViewer();
    }
    
    private void exportResults() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setSelectedFile(new java.io.File("salesforce_enum_results.csv"));
        
        if (fileChooser.showSaveDialog(mainPanel) == JFileChooser.APPROVE_OPTION) {
            try {
                java.io.File file = fileChooser.getSelectedFile();
                java.io.PrintWriter writer = new java.io.PrintWriter(file);
                
                // Write header
                writer.println("Index,Object Name,Status Code,Content Length,Response Time (ms),Notes");
                
                // Write data
                for (int i = 0; i < tableModel.getRowCount(); i++) {
                    StringBuilder line = new StringBuilder();
                    for (int j = 0; j < tableModel.getColumnCount(); j++) {
                        if (j > 0) line.append(",");
                        Object value = tableModel.getValueAt(i, j);
                        line.append(value != null ? value.toString() : "");
                    }
                    writer.println(line.toString());
                }
                
                writer.close();
                log("Results exported to: " + file.getAbsolutePath());
                JOptionPane.showMessageDialog(mainPanel, "Results exported successfully!", "Export Complete", JOptionPane.INFORMATION_MESSAGE);
                
            } catch (Exception e) {
                log("Error exporting results: " + e.getMessage());
                JOptionPane.showMessageDialog(mainPanel, "Error exporting results: " + e.getMessage(), "Export Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }
    
    private void log(String message) {
        SwingUtilities.invokeLater(() -> {
            logArea.append("[" + new java.text.SimpleDateFormat("HH:mm:ss").format(new Date()) + "] " + message + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
        api.logging().logToOutput(message);
    }
    
    private void stopScan() {
        scanStopped = true;
        log("Stopping scan...");
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText("Stopping...");
            stopScanButton.setEnabled(false);
        });
    }
    
    private int getRequestsPerSecond() {
        try {
            int value = Integer.parseInt(requestsPerSecField.getText().trim());
            return Math.max(1, Math.min(10, value)); // Limit between 1 and 10
        } catch (NumberFormatException e) {
            return 2; // Default value
        }
    }
    
    private void applyContentLengthFilter() {
        try {
            int minLength = Integer.parseInt(contentLengthMinField.getText().trim());
            int maxLength = Integer.parseInt(contentLengthMaxField.getText().trim());
            
            // Create a list to store rows to remove
            java.util.List<Integer> rowsToRemove = new ArrayList<>();
            
            // Check each row
            for (int i = 0; i < tableModel.getRowCount(); i++) {
                Object contentLengthObj = tableModel.getValueAt(i, 3);
                if (contentLengthObj instanceof Integer) {
                    int contentLength = (Integer) contentLengthObj;
                    if (contentLength < minLength || contentLength > maxLength) {
                        rowsToRemove.add(i);
                    }
                }
            }
            
            // Remove rows in reverse order to maintain indices
            for (int i = rowsToRemove.size() - 1; i >= 0; i--) {
                tableModel.removeRow(rowsToRemove.get(i));
            }
            
            log("Applied content length filter: " + minLength + " - " + maxLength + " bytes");
            log("Filtered results: " + tableModel.getRowCount() + " rows remaining");
            
        } catch (NumberFormatException e) {
            log("Error: Invalid content length filter values");
            JOptionPane.showMessageDialog(mainPanel, "Please enter valid numbers for content length filter", "Filter Error", JOptionPane.ERROR_MESSAGE);
        }
    }
    
    private void showRequestDialog(String objectName) {
        String requestData = objectRequestMap.get(objectName);
        if (requestData == null) {
            JOptionPane.showMessageDialog(mainPanel, "Request data not available for " + objectName, "Request View", JOptionPane.WARNING_MESSAGE);
            return;
        }
        
        // Create dialog if it doesn't exist
        if (requestViewDialog == null) {
            requestViewDialog = new JDialog((Frame) SwingUtilities.getWindowAncestor(mainPanel), "Request Viewer", false);
            requestViewDialog.setSize(800, 600);
            requestViewDialog.setLocationRelativeTo(mainPanel);
            
            requestViewArea = new JTextArea();
            requestViewArea.setEditable(false);
            requestViewArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            requestViewArea.setBackground(Color.WHITE);
            
            JScrollPane scrollPane = new JScrollPane(requestViewArea);
            scrollPane.setBorder(BorderFactory.createTitledBorder("Raw Request"));
            
            JPanel buttonPanel = new JPanel(new FlowLayout());
            JButton copyButton = new JButton("Copy to Clipboard");
            copyButton.addActionListener(e -> {
                java.awt.datatransfer.StringSelection selection = new java.awt.datatransfer.StringSelection(requestViewArea.getText());
                java.awt.datatransfer.Clipboard clipboard = java.awt.Toolkit.getDefaultToolkit().getSystemClipboard();
                clipboard.setContents(selection, selection);
                log("Request copied to clipboard");
            });
            buttonPanel.add(copyButton);
            
            JButton closeButton = new JButton("Close");
            closeButton.addActionListener(e -> requestViewDialog.setVisible(false));
            buttonPanel.add(closeButton);
            
            requestViewDialog.setLayout(new BorderLayout());
            requestViewDialog.add(scrollPane, BorderLayout.CENTER);
            requestViewDialog.add(buttonPanel, BorderLayout.SOUTH);
        }
        
        // Update content and show dialog
        requestViewDialog.setTitle("Request Viewer - " + objectName);
        requestViewArea.setText(requestData);
        requestViewArea.setCaretPosition(0);
        requestViewDialog.setVisible(true);
    }
    
    private void createRequestResponseViewer() {
        // Create text areas for request and response
        requestTextArea = new JTextArea();
        requestTextArea.setEditable(false);
        requestTextArea.setFont(new Font("Monospaced", Font.PLAIN, 11));
        requestTextArea.setBackground(Color.WHITE);
        requestTextArea.setText("Select a row above to view the request");
        
        responseTextArea = new JTextArea();
        responseTextArea.setEditable(false);
        responseTextArea.setFont(new Font("Monospaced", Font.PLAIN, 11));
        responseTextArea.setBackground(Color.WHITE);
        responseTextArea.setText("Select a row above to view the response");
        
        // Create scroll panes
        JScrollPane requestScrollPane = new JScrollPane(requestTextArea);
        requestScrollPane.setBorder(BorderFactory.createTitledBorder("Request"));
        requestScrollPane.setPreferredSize(new Dimension(400, 200));
        
        JScrollPane responseScrollPane = new JScrollPane(responseTextArea);
        responseScrollPane.setBorder(BorderFactory.createTitledBorder("Response"));
        responseScrollPane.setPreferredSize(new Dimension(400, 200));
        
        // Create split pane for request and response
        requestResponseSplitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, requestScrollPane, responseScrollPane);
        requestResponseSplitPane.setDividerLocation(0.5);
        requestResponseSplitPane.setResizeWeight(0.5);
        requestResponseSplitPane.setOneTouchExpandable(true);
    }
    
    private void displayRequestResponse(String objectName) {
        SwingUtilities.invokeLater(() -> {
            String request = objectRequestMap.get(objectName);
            String response = objectResponseMap.get(objectName);
            
            if (request != null) {
                requestTextArea.setText(request);
                requestTextArea.setCaretPosition(0);
            } else {
                requestTextArea.setText("Request data not available for: " + objectName);
            }
            
            if (response != null) {
                responseTextArea.setText(response);
                responseTextArea.setCaretPosition(0);
            } else {
                responseTextArea.setText("Response data not available for: " + objectName);
            }
        });
    }
    
    private void clearRequestResponseViewer() {
        SwingUtilities.invokeLater(() -> {
            requestTextArea.setText("Select a row above to view the request");
            responseTextArea.setText("Select a row above to view the response");
        });
    }
}