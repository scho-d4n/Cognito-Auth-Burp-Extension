package ptp.ui;

import burp.api.montoya.MontoyaApi;
import ptp.cognito.AuthService;
import ptp.model.CognitoUser;
import ptp.cognito.AuthFlow;
import ptp.cognito.AuthenticationResult;
import ptp.cognito.AuthenticationException;
import ptp.utils.JsonUtils;
import ptp.utils.MfaPromptService;
import ptp.utils.ScopeMatcher;
import ptp.utils.Constants;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class CognitoAuthTab {
    
    private final MontoyaApi montoyaApi;
    private final AuthService authService;
    private final List<CognitoUser> users;
    private volatile CognitoUser currentUser;
    private volatile boolean mfaCancelled = false;
    
    private JPanel mainPanel;
    private JTextField clientIdField;
    private JPasswordField secretField;
    private JTextField hostField;
    private JTable userTable;
    private DefaultTableModel userTableModel;
    private JTextField usernameField;
    private JPasswordField passwordField;
    private JTextField prefixField;
    private JTextField scopeField;
    private JButton authenticateButton;
    private JToggleButton refreshToggle;
    private JToggleButton headerInjectionToggle;
    private JToggleButton mfaPromptToggle;
    private JToggleButton autoSelectToggle;
    private JToggleButton repeaterToggle;
    private JToggleButton intruderToggle;
    private JToggleButton scannerToggle;
    private JToggleButton extensionsToggle;
    private JComboBox<AuthFlow> authFlowComboBox;
    private JComboBox<String> tokenTypeComboBox;
    private JLabel selectedUserLabel;
    private JTextArea logArea;
    private JButton clearLogsButton;
    
    private ScheduledExecutorService statusUpdateExecutor;
    
    public CognitoAuthTab(MontoyaApi montoyaApi, AuthService authService) {
        this.montoyaApi = montoyaApi;
        this.authService = authService;
        this.users = new CopyOnWriteArrayList<>();
        createUI();
        startStatusUpdater();
    }
    
    private void createUI() {
        mainPanel = new JPanel(new BorderLayout(10, 10));
        mainPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        
        // Top Section: Toggle buttons full width
        JPanel topTogglePanel = new JPanel(new BorderLayout(10, 5));
        topTogglePanel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        
        // Left side toggles
        JPanel leftTogglePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        headerInjectionToggle = new JToggleButton("ENABLE");
        headerInjectionToggle.setSelected(true); // Enabled by default
        headerInjectionToggle.addActionListener(e -> {
            // Reset cancelled flag when user manually enables header injection
            if (headerInjectionToggle.isSelected()) {
                resetMfaCancelled();
            }
        });
        leftTogglePanel.add(headerInjectionToggle);
        
        refreshToggle = new JToggleButton("Auto-Refresh");
        leftTogglePanel.add(refreshToggle);
        
        mfaPromptToggle = new JToggleButton("MFA Prompts");
        mfaPromptToggle.setSelected(true); // Enabled by default
        leftTogglePanel.add(mfaPromptToggle);
        
        autoSelectToggle = new JToggleButton("Scope Auto-Select");
        autoSelectToggle.setSelected(false); // Manual mode by default
        leftTogglePanel.add(autoSelectToggle);
        
        // Right side toggles (tool selection)
        JPanel rightTogglePanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        repeaterToggle = new JToggleButton("Repeater");
        repeaterToggle.setSelected(true); // Enabled by default
        rightTogglePanel.add(repeaterToggle);
        
        intruderToggle = new JToggleButton("Intruder");
        intruderToggle.setSelected(true); // Enabled by default
        rightTogglePanel.add(intruderToggle);
        
        scannerToggle = new JToggleButton("Scanner");
        scannerToggle.setSelected(true); // Enabled by default
        rightTogglePanel.add(scannerToggle);
        
        extensionsToggle = new JToggleButton("Extensions");
        extensionsToggle.setSelected(true); // Enabled by default
        rightTogglePanel.add(extensionsToggle);
        
        topTogglePanel.add(leftTogglePanel, BorderLayout.WEST);
        topTogglePanel.add(rightTogglePanel, BorderLayout.EAST);
        
        mainPanel.add(topTogglePanel, BorderLayout.NORTH);
        
        // Middle Section: Current User panel (full width)
        JPanel currentUserPanel = new JPanel(new BorderLayout(5, 5));
        currentUserPanel.setBorder(BorderFactory.createTitledBorder("Current User"));
        
        JPanel userFieldsPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc2 = new GridBagConstraints();
        gbc2.insets = new Insets(5, 8, 5, 8);
        gbc2.anchor = GridBagConstraints.WEST;
        gbc2.fill = GridBagConstraints.HORIZONTAL;
        
        gbc2.gridx = 0;
        gbc2.gridy = 0;
        gbc2.weightx = 0.0;
        userFieldsPanel.add(new JLabel("Client ID:"), gbc2);
        gbc2.gridx = 1;
        gbc2.weightx = 1.0;
        clientIdField = new JTextField(15);
        userFieldsPanel.add(clientIdField, gbc2);
        
        gbc2.gridx = 2;
        gbc2.weightx = 0.0;
        userFieldsPanel.add(new JLabel("Secret:"), gbc2);
        gbc2.gridx = 3;
        gbc2.weightx = 1.0;
        secretField = new JPasswordField(15);
        userFieldsPanel.add(secretField, gbc2);
        
        gbc2.gridx = 0;
        gbc2.gridy = 1;
        gbc2.weightx = 0.0;
        userFieldsPanel.add(new JLabel("Host:"), gbc2);
        gbc2.gridx = 1;
        gbc2.weightx = 1.0;
        hostField = new JTextField(15);
        userFieldsPanel.add(hostField, gbc2);
        
        gbc2.gridx = 2;
        gbc2.weightx = 0.0;
        userFieldsPanel.add(new JLabel("Scope:"), gbc2);
        gbc2.gridx = 3;
        gbc2.weightx = 1.0;
        scopeField = new JTextField(15);
        scopeField.setToolTipText("Optional: Specific domain to apply token. Leave empty to use Burp scope.");
        userFieldsPanel.add(scopeField, gbc2);
        
        gbc2.gridx = 0;
        gbc2.gridy = 2;
        gbc2.weightx = 0.0;
        gbc2.gridwidth = 1;
        userFieldsPanel.add(new JLabel("Username:"), gbc2);
        gbc2.gridx = 1;
        gbc2.weightx = 1.0;
        usernameField = new JTextField(15);
        userFieldsPanel.add(usernameField, gbc2);
        
        gbc2.gridx = 2;
        gbc2.weightx = 0.0;
        userFieldsPanel.add(new JLabel("Prefix:"), gbc2);
        gbc2.gridx = 3;
        gbc2.weightx = 1.0;
        prefixField = new JTextField(15);
        prefixField.setText("Bearer");
        userFieldsPanel.add(prefixField, gbc2);
        
        gbc2.gridx = 0;
        gbc2.gridy = 3;
        gbc2.weightx = 0.0;
        gbc2.gridwidth = 1;
        userFieldsPanel.add(new JLabel("Password:"), gbc2);
        gbc2.gridx = 1;
        gbc2.weightx = 1.0;
        passwordField = new JPasswordField(15);
        userFieldsPanel.add(passwordField, gbc2);
        
        gbc2.gridx = 2;
        gbc2.weightx = 0.0;
        userFieldsPanel.add(new JLabel("AuthFlow:"), gbc2);
        gbc2.gridx = 3;
        gbc2.weightx = 1.0;
        authFlowComboBox = new JComboBox<>(AuthFlow.values());
        authFlowComboBox.setSelectedItem(AuthFlow.USER_PASSWORD_AUTH);
        // Disable CUSTOM_AUTH option
        authFlowComboBox.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                Component c = super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                if (value == AuthFlow.CUSTOM_AUTH) {
                    c.setEnabled(false);
                    setToolTipText("Planned for future");
                }
                return c;
            }
        });
        userFieldsPanel.add(authFlowComboBox, gbc2);
        
        gbc2.gridx = 0;
        gbc2.gridy = 4;
        gbc2.weightx = 0.0;
        gbc2.gridwidth = 1;
        userFieldsPanel.add(new JLabel("Token Type:"), gbc2);
        gbc2.gridx = 1;
        gbc2.weightx = 1.0;
        tokenTypeComboBox = new JComboBox<>(new String[]{"AccessToken", "IdToken"});
        tokenTypeComboBox.setSelectedItem("AccessToken");
        tokenTypeComboBox.setToolTipText("Select which token to use for Authorization header");
        userFieldsPanel.add(tokenTypeComboBox, gbc2);
        
        gbc2.gridx = 0;
        gbc2.gridy = 5;
        gbc2.gridwidth = 4;
        gbc2.fill = GridBagConstraints.NONE;
        gbc2.anchor = GridBagConstraints.WEST;
        gbc2.insets = new Insets(8, 8, 8, 8);
        JButton addUserButton = new JButton("Add User");
        addUserButton.addActionListener(e -> addUser());
        userFieldsPanel.add(addUserButton, gbc2);
        
        userFieldsPanel.setPreferredSize(new Dimension(0, 180));
        currentUserPanel.add(userFieldsPanel, BorderLayout.CENTER);
        
        mainPanel.add(currentUserPanel, BorderLayout.CENTER);
        
        // Bottom Section: User Management table full width
        JPanel userManagementPanel = new JPanel(new BorderLayout(5, 5));
        userManagementPanel.setBorder(BorderFactory.createTitledBorder("User Management"));
        
        // Selected user label at top
        selectedUserLabel = new JLabel("Selected user: None");
        selectedUserLabel.setHorizontalAlignment(SwingConstants.LEFT);
        selectedUserLabel.setForeground(Constants.COLOR_PRIMARY);
        selectedUserLabel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        userManagementPanel.add(selectedUserLabel, BorderLayout.NORTH);
        
        String[] columnNames = {"Username", "Client ID", "Host", "Status", "Expires In"};
        userTableModel = new DefaultTableModel(columnNames, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false; // No editable columns
            }
        };
        userTable = new JTable(userTableModel);
        userTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        userTable.setRowHeight(25);
        userTable.getTableHeader().setReorderingAllowed(false);
        
        // Set column widths
        userTable.getColumnModel().getColumn(0).setPreferredWidth(150);
        userTable.getColumnModel().getColumn(1).setPreferredWidth(150);
        userTable.getColumnModel().getColumn(2).setPreferredWidth(200);
        userTable.getColumnModel().getColumn(3).setPreferredWidth(120);
        userTable.getColumnModel().getColumn(4).setPreferredWidth(100);
        
        // Add custom renderers for Status and Expires In columns
        userTable.getColumnModel().getColumn(3).setCellRenderer(new StatusCellRenderer());
        userTable.getColumnModel().getColumn(4).setCellRenderer(new TimerCellRenderer());
        
        // Remove Actions column renderer/editor since we removed that column
        
        JScrollPane tableScrollPane = new JScrollPane(userTable);
        tableScrollPane.setPreferredSize(new Dimension(0, 200));
        userManagementPanel.add(tableScrollPane, BorderLayout.CENTER);
        
        JPanel userButtonPanel = new JPanel(new BorderLayout(5, 5));
        
        // Left side buttons
        JPanel leftButtonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 5));
        JButton selectUserButton = new JButton("Select User");
        selectUserButton.setBackground(Constants.COLOR_PRIMARY);
        selectUserButton.setForeground(Color.WHITE);
        selectUserButton.setOpaque(true);
        selectUserButton.addActionListener(e -> selectUser());
        leftButtonPanel.add(selectUserButton);
        
        JButton removeUserButton = new JButton("Remove User");
        removeUserButton.addActionListener(e -> removeUser());
        leftButtonPanel.add(removeUserButton);
        
        JButton exportButton = new JButton("Export");
        exportButton.addActionListener(e -> exportUsers());
        leftButtonPanel.add(exportButton);
        
        JButton importButton = new JButton("Import");
        importButton.addActionListener(e -> importUsers());
        leftButtonPanel.add(importButton);
        
        // Right side buttons
        JPanel rightButtonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 5));
        
        // Authenticate button (leftmost in right group)
        authenticateButton = new JButton("Authenticate");
        authenticateButton.setBackground(Constants.COLOR_PRIMARY);
        authenticateButton.setForeground(Color.WHITE);
        authenticateButton.setOpaque(true);
        authenticateButton.addActionListener(e -> performAuthentication());
        rightButtonPanel.add(authenticateButton);
        
        // Refresh Session button
        JButton refreshSessionButton = new JButton("Refresh Session");
        refreshSessionButton.addActionListener(e -> refreshSession());
        rightButtonPanel.add(refreshSessionButton);
        
        JButton copyAccessTokenButton = new JButton("Copy Access Token");
        copyAccessTokenButton.addActionListener(e -> copyToken("AccessToken"));
        rightButtonPanel.add(copyAccessTokenButton);
        
        JButton copyRefreshTokenButton = new JButton("Copy Refresh Token");
        copyRefreshTokenButton.addActionListener(e -> copyToken("RefreshToken"));
        rightButtonPanel.add(copyRefreshTokenButton);
        
        JButton copyIdTokenButton = new JButton("Copy ID Token");
        copyIdTokenButton.addActionListener(e -> copyToken("IdToken"));
        rightButtonPanel.add(copyIdTokenButton);
        
        // Clear Session button (rightmost)
        JButton clearSessionButton = new JButton("Clear Session");
        clearSessionButton.addActionListener(e -> clearSession());
        rightButtonPanel.add(clearSessionButton);
        
        userButtonPanel.add(leftButtonPanel, BorderLayout.WEST);
        userButtonPanel.add(rightButtonPanel, BorderLayout.EAST);
        
        userManagementPanel.add(userButtonPanel, BorderLayout.SOUTH);
        
        // Logs panel
        JPanel bottomPanel = new JPanel(new BorderLayout(5, 5));
        bottomPanel.setBorder(BorderFactory.createTitledBorder("Logs"));
        
        logArea = new JTextArea(8, 80);
        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        logArea.setBackground(UIManager.getColor("TextArea.background"));
        JScrollPane logScrollPane = new JScrollPane(logArea);
        logScrollPane.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED);
        logScrollPane.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        bottomPanel.add(logScrollPane, BorderLayout.CENTER);
        
        JPanel logButtonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 5));
        clearLogsButton = new JButton("Clear Logs");
        clearLogsButton.addActionListener(e -> logArea.setText(""));
        logButtonPanel.add(clearLogsButton);
        bottomPanel.add(logButtonPanel, BorderLayout.EAST);
        
        // Create a container for user management and logs
        JPanel bottomContainer = new JPanel(new BorderLayout(5, 5));
        bottomContainer.add(userManagementPanel, BorderLayout.CENTER);
        bottomContainer.add(bottomPanel, BorderLayout.SOUTH);
        
        mainPanel.add(bottomContainer, BorderLayout.SOUTH);
    }
    
    private void addUser() {
        String clientId = clientIdField.getText().trim();
        String secret = new String(secretField.getPassword());
        String host = hostField.getText().trim();
        String username = usernameField.getText().trim();
        String password = new String(passwordField.getPassword());
        AuthFlow selectedAuthFlow = (AuthFlow) authFlowComboBox.getSelectedItem();
        
        // Check if CUSTOM_AUTH is selected
        if (selectedAuthFlow == AuthFlow.CUSTOM_AUTH) {
            JOptionPane.showMessageDialog(
                mainPanel,
                "CUSTOM_AUTH is not yet implemented. \n\nPlease select USER_PASSWORD_AUTH or USER_SRP_AUTH instead.",
                "CUSTOM_AUTH Not Implemented",
                JOptionPane.INFORMATION_MESSAGE
            );
            return;
        }
        
        if (clientId.isEmpty() || secret.isEmpty() || host.isEmpty()) {
            log("Error: Please fill in Client ID, Secret, and Host");
            return;
        }
        
        if (username.isEmpty()) {
            log("Error: Please enter a username");
            return;
        }
        
        if (password.isEmpty()) {
            log("Error: Please enter a password");
            return;
        }
        
        CognitoUser user = new CognitoUser(username, password, clientId, secret, host);
        user.setPrefix(prefixField.getText().trim());
        user.setScope(scopeField.getText().trim());
        user.setAuthFlow(selectedAuthFlow);
        String selectedTokenType = (String) tokenTypeComboBox.getSelectedItem();
        user.setUseIdToken("IdToken".equals(selectedTokenType));
        users.add(user);
        updateUserTableRow(users.size() - 1);
        log("Added user: " + user.getUsername());
        
        usernameField.setText("");
        passwordField.setText("");
    }
    
    private void selectUser() {
        int selectedRow = userTable.getSelectedRow();
        if (selectedRow == -1) {
            log("Error: Please select a user from the table");
            return;
        }
        
        currentUser = users.get(selectedRow);
        clientIdField.setText(currentUser.getClientId());
        secretField.setText(currentUser.getSecret());
        hostField.setText(currentUser.getHost());
        usernameField.setText(currentUser.getUsername());
        passwordField.setText(currentUser.getPassword());
        prefixField.setText(currentUser.getPrefix());
        scopeField.setText(currentUser.getScope() != null ? currentUser.getScope() : "");
        authFlowComboBox.setSelectedItem(currentUser.getAuthFlow() != null ? currentUser.getAuthFlow() : AuthFlow.USER_PASSWORD_AUTH);
        tokenTypeComboBox.setSelectedItem(currentUser.isUseIdToken() ? "IdToken" : "AccessToken");
        selectedUserLabel.setText("Selected user: " + currentUser.getUsername());
        log("Selected user: " + currentUser.getUsername());
    }
    
    private void removeUser() {
        int selectedRow = userTable.getSelectedRow();
        if (selectedRow == -1) {
            log("Error: Please select a user from the table");
            return;
        }
        
        CognitoUser user = users.get(selectedRow);
        if (user == currentUser) {
            currentUser = null;
            clientIdField.setText("");
            secretField.setText("");
            hostField.setText("");
            usernameField.setText("");
            passwordField.setText("");
            prefixField.setText(Constants.DEFAULT_PREFIX);
            scopeField.setText("");
            selectedUserLabel.setText("Selected user: None");
        }
        
        users.remove(selectedRow);
        userTableModel.removeRow(selectedRow);
        log("Removed user: " + user.getUsername());
    }
    
    private void clearSession() {
        int selectedRow = userTable.getSelectedRow();
        if (selectedRow == -1) {
            log("Error: Please select a user from the table");
            return;
        }
        
        CognitoUser user = users.get(selectedRow);
        user.clearTokens();
        updateUserTableRow(selectedRow);
        log("Cleared session for user: " + user.getUsername());
    }
    
    private void refreshSession() {
        if (currentUser == null) {
            log("Error: Please select a user first");
            return;
        }
        
        String refreshToken = currentUser.getRefreshToken();
        if (refreshToken == null || refreshToken.isEmpty()) {
            log("Error: No refresh token available for user: " + currentUser.getUsername() + ". Please authenticate first.");
            return;
        }
        
        log("Refreshing token for user: " + currentUser.getUsername());
        
        // Run refresh in background thread to avoid blocking EDT
        Executors.newSingleThreadExecutor().execute(() -> {
            try {
                AuthenticationResult result = authService.refreshToken(currentUser);
                if (result.isUsedDefaultExpiry()) {
                    SwingUtilities.invokeLater(() -> {
                        log("Warning: ExpiresIn not found in refresh token response, using default value (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                    });
                }
                currentUser.setTokens(
                    result.getAccessToken(),
                    result.getIdToken(),
                    result.getRefreshToken(),
                    result.getExpiresIn()
                );
                SwingUtilities.invokeLater(() -> {
                    log("Token refreshed successfully for user: " + currentUser.getUsername());
                    resetMfaCancelled(); // Reset cancelled flag on successful refresh
                    int userIndex = users.indexOf(currentUser);
                    if (userIndex >= 0) {
                        updateUserTableRow(userIndex);
                    }
                });
            } catch (AuthenticationException e) {
                SwingUtilities.invokeLater(() -> {
                    String errorMessage = e.getMessage();
                    log("Error refreshing token for user " + currentUser.getUsername() + ": " + errorMessage);
                    
                    // Check if the error is about unable to extract Cognito username
                    if (errorMessage != null && errorMessage.contains("Unable to extract Cognito username")) {
                        JOptionPane.showMessageDialog(
                            mainPanel,
                            "Session refresh failed: Unable to extract Cognito username from tokens.\n\n" +
                            "This usually means there is no active session or the tokens are invalid.\n\n" +
                            "Please authenticate again to establish a new session.",
                            "Cognito Auth - Session Refresh Failed",
                            JOptionPane.ERROR_MESSAGE
                        );
                        // Don't clear tokens for extraction errors - tokens might still be valid
                    } else {
                        // Only clear tokens if the actual refresh API call failed
                        currentUser.clearTokens();
                    }
                    
                    int userIndex = users.indexOf(currentUser);
                    if (userIndex >= 0) {
                        updateUserTableRow(userIndex);
                    }
                });
            } catch (Exception e) {
                SwingUtilities.invokeLater(() -> {
                    log("Unexpected error refreshing token: " + e.getMessage());
                    JOptionPane.showMessageDialog(
                        mainPanel,
                        "Session refresh failed: " + e.getMessage() + "\n\nPlease authenticate again.",
                        "Cognito Auth - Session Refresh Failed",
                        JOptionPane.ERROR_MESSAGE
                    );
                });
            }
        });
    }
    
    private void performAuthentication() {
        if (currentUser == null) {
            log("Error: Please select a user first");
            return;
        }
        
        String clientId = clientIdField.getText().trim();
        String secret = new String(secretField.getPassword());
        String host = hostField.getText().trim();
        
        if (clientId.isEmpty() || secret.isEmpty() || host.isEmpty()) {
            log("Error: Please fill in Client ID, Secret, and Host");
            return;
        }
        
        currentUser.setPassword(new String(passwordField.getPassword()));
        currentUser.setPrefix(prefixField.getText().trim());
        currentUser.setScope(scopeField.getText().trim());
        currentUser.setAuthFlow((AuthFlow) authFlowComboBox.getSelectedItem());
        
        authenticateButton.setEnabled(false);
        log("Authenticating user: " + currentUser.getUsername());
        
        Executors.newSingleThreadExecutor().execute(() -> {
            String mfaToken = null; // Declare outside try block for catch block access
            try {
                // Try authentication - if MFA is required, it will be handled
                
                // For USER_PASSWORD_AUTH, check if MFA is needed first
                AuthFlow authFlow = currentUser.getAuthFlow();
                if (authFlow == null) {
                    authFlow = AuthFlow.USER_PASSWORD_AUTH;
                }
                
                if (authFlow == AuthFlow.USER_PASSWORD_AUTH) {
                    try {
                        boolean needsMfa = authService.requiresMfa(currentUser);
                        if (needsMfa) {
                            // Prompt for MFA token
                            final String[] mfaResult = new String[1];
                            final Object lock = new Object();
                            
                            mfaToken = MfaPromptService.promptForMfaToken(
                                currentUser.getUsername(),
                                "MFA token required for user: " + currentUser.getUsername()
                            );
                            
                            if (mfaToken == null || mfaToken.trim().isEmpty()) {
                                SwingUtilities.invokeLater(() -> {
                                    log("MFA token not provided - authentication cancelled");
                                    authenticateButton.setEnabled(true);
                                });
                                return;
                            }
                            
                            mfaToken = mfaToken.trim();
                        }
                    } catch (Exception e) {
                        // If requiresMfa fails, try authentication anyway - it will handle MFA
                        log("Could not check MFA requirement, proceeding with authentication: " + e.getMessage());
                    }
                }
                // For SRP, MFA will be handled during the authentication flow if needed
                
                // Perform authentication with MFA token (if needed)
                AuthenticationResult result = authService.authenticate(currentUser, mfaToken);
                if (result.isUsedDefaultExpiry()) {
                    SwingUtilities.invokeLater(() -> {
                        log("Warning: ExpiresIn not found in OAuth response, using default value (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                    });
                }
                currentUser.setTokens(
                    result.getAccessToken(),
                    result.getIdToken(),
                    result.getRefreshToken(),
                    result.getExpiresIn()
                );
                
                SwingUtilities.invokeLater(() -> {
                    log("Authentication successful for user: " + currentUser.getUsername());
                    authenticateButton.setEnabled(true);
                    resetMfaCancelled();
                    int userIndex = users.indexOf(currentUser);
                    if (userIndex >= 0) {
                        updateUserTableRow(userIndex);
                    }
                });
            } catch (AuthenticationException e) {
                // Check if this is an MFA challenge that we need to handle
                String errorMsg = e.getMessage();
                if ((errorMsg != null && (errorMsg.contains("Session") || errorMsg.contains("challenge"))) || 
                    (mfaToken == null && errorMsg != null && errorMsg.contains("MFA"))) {
                    // Prompt for MFA token and retry
                    final String[] mfaResult = new String[1];
                    final Object lock = new Object();
                    
                    String mfaTokenRetry = MfaPromptService.promptForMfaToken(
                        currentUser.getUsername(),
                        "MFA token required for user: " + currentUser.getUsername()
                    );
                    
                    if (mfaTokenRetry != null && !mfaTokenRetry.trim().isEmpty()) {
                        // Retry with MFA token
                        try {
                            AuthenticationResult result = authService.authenticate(currentUser, mfaTokenRetry.trim());
                            if (result.isUsedDefaultExpiry()) {
                                SwingUtilities.invokeLater(() -> {
                                    log("Warning: ExpiresIn not found in OAuth response, using default value (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                                });
                            }
                            currentUser.setTokens(
                                result.getAccessToken(),
                                result.getIdToken(),
                                result.getRefreshToken(),
                                result.getExpiresIn()
                            );
                            SwingUtilities.invokeLater(() -> {
                                log("Authentication successful for user: " + currentUser.getUsername());
                                authenticateButton.setEnabled(true);
                                resetMfaCancelled();
                                int userIndex = users.indexOf(currentUser);
                                if (userIndex >= 0) {
                                    updateUserTableRow(userIndex);
                                }
                            });
                        } catch (Exception e2) {
                            SwingUtilities.invokeLater(() -> {
                                log("Authentication failed: " + e2.getMessage());
                                authenticateButton.setEnabled(true);
                            });
                        }
                    } else {
                        SwingUtilities.invokeLater(() -> {
                            log("MFA token not provided - authentication cancelled");
                            authenticateButton.setEnabled(true);
                        });
                    }
                } else {
                    SwingUtilities.invokeLater(() -> {
                        log("Authentication failed: " + e.getMessage());
                        authenticateButton.setEnabled(true);
                    });
                }
            } catch (Exception e) {
                SwingUtilities.invokeLater(() -> {
                    log("Authentication error: " + e.getMessage());
                    authenticateButton.setEnabled(true);
                });
            }
        });
    }
    
    private void copyToken(String tokenType) {
        int selectedRow = userTable.getSelectedRow();
        if (selectedRow == -1) {
            log("Error: Please select a user from the table");
            return;
        }
        
        if (selectedRow >= users.size()) {
            log("Error: Invalid user selection");
            return;
        }
        
        CognitoUser user = users.get(selectedRow);
        String token = null;
        
        switch (tokenType) {
            case "AccessToken":
                token = user.getAccessToken();
                break;
            case "RefreshToken":
                token = user.getRefreshToken();
                break;
            case "IdToken":
                token = user.getIdToken();
                break;
        }
        
        if (token == null || token.isEmpty()) {
            log("Error: No " + tokenType + " available for user: " + user.getUsername());
            return;
        }
        
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
            new java.awt.datatransfer.StringSelection(token), null);
        log(tokenType + " copied to clipboard for user: " + user.getUsername());
    }
    
    public void performReAuthentication(String mfaToken) {
        if (currentUser == null) {
            return;
        }
        
        currentUser.setMfaToken(mfaToken);
        
        try {
            AuthenticationResult result = authService.authenticate(currentUser, mfaToken);
            if (result.isUsedDefaultExpiry()) {
                log("Warning: ExpiresIn not found in OAuth response, using default value (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
            }
            currentUser.setTokens(
                result.getAccessToken(),
                result.getIdToken(),
                result.getRefreshToken(),
                result.getExpiresIn()
            );
            log("Re-authentication successful for user: " + currentUser.getUsername());
            resetMfaCancelled(); // Reset cancelled flag on successful re-authentication
            SwingUtilities.invokeLater(() -> {
                int userIndex = users.indexOf(currentUser);
                if (userIndex >= 0) {
                    updateUserTableRow(userIndex);
                }
            });
        } catch (AuthenticationException e) {
            log("Re-authentication failed: " + e.getMessage());
            throw new RuntimeException("Re-authentication failed", e);
        }
    }
    
    public CognitoUser getCurrentUser() {
        return currentUser;
    }
    
    public List<CognitoUser> getAllUsers() {
        return new ArrayList<>(users);
    }
    
    public CognitoUser getUserByScope(String url) {
        return ScopeMatcher.findUserByScope(url, users);
    }
    
    public boolean isAutoSelectEnabled() {
        return autoSelectToggle != null && autoSelectToggle.isSelected();
    }
    
    public boolean isRefreshEnabled() {
        return refreshToggle != null && refreshToggle.isSelected();
    }
    
    public boolean isHeaderInjectionEnabled() {
        // If MFA was cancelled, disable header injection
        if (mfaCancelled) {
            return false;
        }
        return headerInjectionToggle != null && headerInjectionToggle.isSelected();
    }
    
    public boolean isMfaCancelled() {
        return mfaCancelled;
    }
    
    public void setMfaCancelled(boolean cancelled) {
        this.mfaCancelled = cancelled;
        if (cancelled && headerInjectionToggle != null) {
            // Disable header injection toggle when MFA is cancelled
            SwingUtilities.invokeLater(() -> {
                headerInjectionToggle.setSelected(false);
                log("MFA prompt cancelled - Header injection disabled. Re-authenticate or re-enable header injection to continue.");
            });
        }
    }
    
    public void disableHeaderInjection(String reason) {
        if (headerInjectionToggle != null) {
            SwingUtilities.invokeLater(() -> {
                headerInjectionToggle.setSelected(false);
                if (reason != null && !reason.isEmpty()) {
                    log(reason);
                }
            });
        }
    }
    
    public void resetMfaCancelled() {
        this.mfaCancelled = false;
    }
    
    public boolean isMfaPromptEnabled() {
        return mfaPromptToggle != null && mfaPromptToggle.isSelected();
    }
    
    public boolean isRepeaterEnabled() {
        return repeaterToggle != null && repeaterToggle.isSelected();
    }
    
    public boolean isIntruderEnabled() {
        return intruderToggle != null && intruderToggle.isSelected();
    }
    
    public boolean isScannerEnabled() {
        return scannerToggle != null && scannerToggle.isSelected();
    }
    
    public boolean isExtensionsEnabled() {
        return extensionsToggle != null && extensionsToggle.isSelected();
    }
    
    public void performRefreshToken() {
        if (currentUser == null) {
            return;
        }
        
        // Don't refresh if MFA was cancelled
        if (mfaCancelled) {
            return;
        }
        
        try {
            AuthenticationResult result = authService.refreshToken(currentUser);
            if (result.isUsedDefaultExpiry()) {
                log("Warning: ExpiresIn not found in refresh token response, using default value (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
            }
            currentUser.setTokens(
                result.getAccessToken(),
                result.getIdToken(),
                result.getRefreshToken(),
                result.getExpiresIn()
            );
            log("Token refreshed successfully for user: " + currentUser.getUsername());
            resetMfaCancelled(); // Reset cancelled flag on successful refresh
            SwingUtilities.invokeLater(() -> {
                int userIndex = users.indexOf(currentUser);
                if (userIndex >= 0) {
                    updateUserTableRow(userIndex);
                }
            });
        } catch (AuthenticationException e) {
            log("Token refresh failed: " + e.getMessage());
            throw new RuntimeException("Token refresh failed", e);
        }
    }
    
    private void startStatusUpdater() {
        statusUpdateExecutor = Executors.newSingleThreadScheduledExecutor();
        // Update all table rows every second for timer display
        statusUpdateExecutor.scheduleAtFixedRate(() -> {
            SwingUtilities.invokeLater(() -> {
                for (int i = 0; i < users.size(); i++) {
                    updateUserTableRow(i);
                }
                if (userTable != null) {
                    userTable.repaint();
                }
            });
        }, 0, 1, TimeUnit.SECONDS);
        // Also schedule token refresh check every minute
        statusUpdateExecutor.scheduleAtFixedRate(this::checkAndRefreshToken, 60, 60, TimeUnit.SECONDS);
    }
    
    private void checkAndRefreshToken() {
        // Don't refresh if MFA was cancelled
        if (mfaCancelled) {
            return;
        }
        
        // Only refresh if auto-refresh is enabled
        if (!isRefreshEnabled()) {
            return;
        }
        
        // Refresh all authenticated users, not just current
        for (CognitoUser user : users) {
            // Check if token is expired
            if (!user.hasValidToken()) {
                continue;
            }
            
            // Check if we have a refresh token
            if (user.getRefreshToken() == null || user.getRefreshToken().isEmpty()) {
                continue;
            }
            
            // Check if token is expired or will expire soon (within 2 minutes = 120000 ms)
            long expiresAt = user.getExpiresAt();
            long now = System.currentTimeMillis();
            long remaining = expiresAt - now;
            
            // Refresh if token is expired or will expire within threshold
            if (remaining <= Constants.TOKEN_REFRESH_THRESHOLD_MS) {
                // Token is expired or about to expire, try to refresh
                try {
                    AuthenticationResult result = authService.refreshToken(user);
                    if (result.isUsedDefaultExpiry()) {
                        log("Warning: ExpiresIn not found in refresh token response for user " + user.getUsername() + ", using default value (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                    }
                    user.setTokens(
                        result.getAccessToken(),
                        result.getIdToken(),
                        result.getRefreshToken(),
                        result.getExpiresIn()
                    );
                    log("Token automatically refreshed for user: " + user.getUsername() + " (expires in " + (remaining / 1000) + " seconds)");
                    SwingUtilities.invokeLater(() -> updateUserTableRow(users.indexOf(user)));
                } catch (Exception e) {
                    // Log error but don't throw - we'll try again on next check or when request is sent
                    log("Background token refresh failed for user " + user.getUsername() + ": " + e.getMessage());
                }
            }
        }
        
        // Also update current user's display if set
        if (currentUser != null) {
            SwingUtilities.invokeLater(() -> {
                int userIndex = users.indexOf(currentUser);
                if (userIndex >= 0) {
                    updateUserTableRow(userIndex);
                }
            });
        }
    }
    
    private void updateUserTableRow(int rowIndex) {
        if (rowIndex < 0 || rowIndex >= users.size()) {
            return;
        }
        
        CognitoUser user = users.get(rowIndex);
        final String status;
        final String expiresIn;
        
        if (user.hasValidToken()) {
            long expiresAt = user.getExpiresAt();
            long now = System.currentTimeMillis();
            long remaining = expiresAt - now;
            
            if (remaining > 0) {
                status = "Authenticated";
                long minutes = remaining / 60000;
                long seconds = (remaining % 60000) / 1000;
                expiresIn = String.format("%d:%02d", minutes, seconds);
            } else {
                status = "Expired";
                expiresIn = "Expired";
            }
        } else if (user.getAccessToken() != null && !user.getAccessToken().isEmpty()) {
            status = "Expired";
            expiresIn = "Expired";
        } else {
            status = "Not Authenticated";
            expiresIn = "";
        }
        
        final int finalRowIndex = rowIndex;
        final CognitoUser finalUser = user;
        SwingUtilities.invokeLater(() -> {
            if (finalRowIndex < userTableModel.getRowCount()) {
                // Update existing row
                userTableModel.setValueAt(finalUser.getUsername(), finalRowIndex, 0);
                userTableModel.setValueAt(finalUser.getClientId(), finalRowIndex, 1);
                userTableModel.setValueAt(finalUser.getHost(), finalRowIndex, 2);
                userTableModel.setValueAt(status, finalRowIndex, 3);
                userTableModel.setValueAt(expiresIn, finalRowIndex, 4);
            } else {
                // Add new row
                userTableModel.addRow(new Object[]{
                    finalUser.getUsername(),
                    finalUser.getClientId(),
                    finalUser.getHost(),
                    status,
                    expiresIn
                });
            }
        });
    }
    
    
    private void log(String message) {
        String timestamp = new SimpleDateFormat("HH:mm:ss").format(new Date());
        String logMessage = "[" + timestamp + "] " + message;
        SwingUtilities.invokeLater(() -> {
            logArea.append(logMessage + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
        montoyaApi.logging().logToOutput(logMessage);
    }
    
    public Component getUiComponent() {
        return mainPanel;
    }
    
    public String getCaption() {
        return "Cognito Auth";
    }
    
    public void shutdown() {
        if (statusUpdateExecutor != null) {
            statusUpdateExecutor.shutdown();
        }
    }
    
    private void exportUsers() {
        if (users.isEmpty()) {
            log("No users to export");
            return;
        }
        
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("Export Users");
        fileChooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("JSON files", "json"));
        fileChooser.setSelectedFile(new File("cognito-users.json"));
        
        int result = fileChooser.showSaveDialog(mainPanel);
        if (result == JFileChooser.APPROVE_OPTION) {
            File file = fileChooser.getSelectedFile();
            if (!file.getName().toLowerCase().endsWith(".json")) {
                file = new File(file.getAbsolutePath() + ".json");
            }
            
            try {
                StringBuilder json = new StringBuilder();
                json.append("{\n  \"users\": [\n");
                
                for (int i = 0; i < users.size(); i++) {
                    CognitoUser user = users.get(i);
                    json.append("    {\n");
                    json.append("      \"username\": \"").append(JsonUtils.escapeJson(user.getUsername())).append("\",\n");
                    json.append("      \"password\": \"").append(JsonUtils.escapeJson(user.getPassword())).append("\",\n");
                    json.append("      \"clientId\": \"").append(JsonUtils.escapeJson(user.getClientId())).append("\",\n");
                    json.append("      \"secret\": \"").append(JsonUtils.escapeJson(user.getSecret())).append("\",\n");
                    json.append("      \"host\": \"").append(JsonUtils.escapeJson(user.getHost())).append("\",\n");
                    json.append("      \"prefix\": \"").append(JsonUtils.escapeJson(user.getPrefix())).append("\",\n");
                    json.append("      \"scope\": \"").append(JsonUtils.escapeJson(user.getScope())).append("\",\n");
                    json.append("      \"useIdToken\": ").append(user.isUseIdToken()).append(",\n");
                    json.append("      \"authFlow\": \"").append(user.getAuthFlow() != null ? user.getAuthFlow().name() : "USER_PASSWORD_AUTH").append("\"\n");
                    json.append("    }");
                    if (i < users.size() - 1) {
                        json.append(",");
                    }
                    json.append("\n");
                }
                
                json.append("  ]\n}");
                
                Files.write(Paths.get(file.getAbsolutePath()), json.toString().getBytes(StandardCharsets.UTF_8));
                log("Exported " + users.size() + " user(s) to " + file.getName());
            } catch (Exception e) {
                log("Error exporting users: " + e.getMessage());
            }
        }
    }
    
    private void importUsers() {
        JFileChooser fileChooser = new JFileChooser();
        fileChooser.setDialogTitle("Import Users");
        fileChooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("JSON files", "json"));
        
        int result = fileChooser.showOpenDialog(mainPanel);
        if (result == JFileChooser.APPROVE_OPTION) {
            File file = fileChooser.getSelectedFile();
            
            try {
                String content = new String(Files.readAllBytes(Paths.get(file.getAbsolutePath())), StandardCharsets.UTF_8);
                
                int userCount = 0;
                int startIdx = content.indexOf("\"users\":");
                if (startIdx == -1) {
                    log("Error: Invalid JSON format - missing 'users' array");
                    return;
                }
                
                int arrayStart = content.indexOf("[", startIdx);
                if (arrayStart == -1) {
                    log("Error: Invalid JSON format - missing users array");
                    return;
                }
                
                int braceStart = arrayStart;
                while ((braceStart = content.indexOf("{", braceStart + 1)) != -1) {
                    int braceEnd = findMatchingBrace(content, braceStart);
                    if (braceEnd == -1) break;
                    
                    String userJson = content.substring(braceStart, braceEnd + 1);
                    CognitoUser user = parseUserFromJson(userJson);
                    if (user != null) {
                        users.add(user);
                        updateUserTableRow(users.size() - 1);
                        userCount++;
                    }
                    
                    braceStart = braceEnd;
                }
                
                log("Imported " + userCount + " user(s) from " + file.getName());
            } catch (Exception e) {
                log("Error importing users: " + e.getMessage());
            }
        }
    }
    
    private int findMatchingBrace(String content, int start) {
        int depth = 0;
        for (int i = start; i < content.length(); i++) {
            if (content.charAt(i) == '{') {
                depth++;
            } else if (content.charAt(i) == '}') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }
    
    private CognitoUser parseUserFromJson(String userJson) {
        try {
            String username = JsonUtils.extractJsonField(userJson, "username");
            String password = JsonUtils.extractJsonField(userJson, "password");
            String clientId = JsonUtils.extractJsonField(userJson, "clientId");
            String secret = JsonUtils.extractJsonField(userJson, "secret");
            String host = JsonUtils.extractJsonField(userJson, "host");
            
            if (username == null || password == null || clientId == null || secret == null || host == null) {
                return null;
            }
            
            CognitoUser user = new CognitoUser(username, password, clientId, secret, host);
            String prefix = JsonUtils.extractJsonField(userJson, "prefix");
            if (prefix != null) {
                user.setPrefix(prefix);
            }
            String scope = JsonUtils.extractJsonField(userJson, "scope");
            if (scope != null) {
                user.setScope(scope);
            }
            
            String useIdTokenStr = JsonUtils.extractJsonField(userJson, "useIdToken");
            if (useIdTokenStr != null) {
                user.setUseIdToken(Boolean.parseBoolean(useIdTokenStr));
            }
            
            String authFlowStr = JsonUtils.extractJsonField(userJson, "authFlow");
            if (authFlowStr != null) {
                try {
                    user.setAuthFlow(AuthFlow.valueOf(authFlowStr));
                } catch (IllegalArgumentException e) {
                    // Default to USER_PASSWORD_AUTH if invalid
                    user.setAuthFlow(AuthFlow.USER_PASSWORD_AUTH);
                }
            }
            
            return user;
        } catch (Exception e) {
            return null;
        }
    }
    
    // Custom cell renderers for table
    private class StatusCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            if (value != null) {
                String status = value.toString();
                if ("Authenticated".equals(status)) {
                    c.setForeground(Constants.COLOR_SUCCESS);
                } else if ("Expired".equals(status)) {
                    c.setForeground(Constants.COLOR_ERROR);
                } else {
                    c.setForeground(Constants.COLOR_GRAY);
                }
            }
            return c;
        }
    }
    
    private class TimerCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            if (row < users.size()) {
                CognitoUser user = users.get(row);
                if (user.hasValidToken()) {
                    long expiresAt = user.getExpiresAt();
                    long now = System.currentTimeMillis();
                    long remaining = expiresAt - now;
                    if (remaining > 0) {
                        long minutes = remaining / 60000;
                        long seconds = (remaining % 60000) / 1000;
                        setText(String.format("%d:%02d", minutes, seconds));
                        c.setForeground(Constants.COLOR_SUCCESS);
                    } else {
                        setText("Expired");
                        c.setForeground(Constants.COLOR_ERROR);
                    }
                } else {
                    setText("");
                    c.setForeground(Constants.COLOR_GRAY);
                }
            }
            return c;
        }
    }
    
}

