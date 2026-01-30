package ptp.http;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import ptp.ui.CognitoAuthTab;
import ptp.model.CognitoUser;
import ptp.utils.ScopeMatcher;
import ptp.utils.MfaPromptService;

public class RequestHandler implements HttpHandler {
    
    private final MontoyaApi montoyaApi;
    private final CognitoAuthTab authTab;
    
    public RequestHandler(MontoyaApi montoyaApi, CognitoAuthTab authTab) {
        this.montoyaApi = montoyaApi;
        this.authTab = authTab;
    }
    
    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
        // Check if automatic header injection is enabled - if not, skip all processing
        if (!authTab.isHeaderInjectionEnabled()) {
            return RequestToBeSentAction.continueWith(requestToBeSent);
        }
        
        // Check if the tool that initiated the request has its toggle enabled
        ToolSource toolSource = requestToBeSent.toolSource();
        ToolType toolType = toolSource.toolType();
        boolean toolEnabled = false;
        
        boolean repeaterEnabled = authTab.isRepeaterEnabled();
        boolean intruderEnabled = authTab.isIntruderEnabled();
        boolean scannerEnabled = authTab.isScannerEnabled();
        boolean extensionsEnabled = authTab.isExtensionsEnabled();
        
        if (toolType == ToolType.REPEATER) {
            toolEnabled = repeaterEnabled;
        } else if (toolType == ToolType.INTRUDER) {
            toolEnabled = intruderEnabled;
        } else if (toolType == ToolType.SCANNER) {
            toolEnabled = scannerEnabled;
        } else if (toolType == ToolType.EXTENSIONS) {
            toolEnabled = extensionsEnabled;
        }
        
        if (!toolEnabled) {
            return RequestToBeSentAction.continueWith(requestToBeSent);
        }
        
        CognitoUser currentUser;
        
        // Check if auto-select is enabled
        if (authTab.isAutoSelectEnabled()) {
            // Find user by scope matching
            currentUser = ScopeMatcher.findUserByScope(requestToBeSent.url().toString(), authTab.getAllUsers());
            if (currentUser == null) {
                // No matching user found - check if request is in Burp scope
                if (!montoyaApi.scope().isInScope(requestToBeSent.url())) {
                    return RequestToBeSentAction.continueWith(requestToBeSent);
                }
                // If in Burp scope but no user scope match, try to find any user without scope
                for (CognitoUser user : authTab.getAllUsers()) {
                    String userScope = user.getScope();
                    if (userScope == null || userScope.trim().isEmpty()) {
                        currentUser = user;
                        break;
                    }
                }
            }
        } else {
            // Manual mode - use selected user
            currentUser = authTab.getCurrentUser();
        }
        
        if (currentUser == null) {
            return RequestToBeSentAction.continueWith(requestToBeSent);
        }
        
        // Check scope matching
        String userScope = currentUser.getScope();
        if (userScope != null && !userScope.trim().isEmpty()) {
            if (!ScopeMatcher.matchesScope(requestToBeSent.url().toString(), userScope)) {
                return RequestToBeSentAction.continueWith(requestToBeSent);
            }
        } else {
            if (!montoyaApi.scope().isInScope(requestToBeSent.url())) {
                return RequestToBeSentAction.continueWith(requestToBeSent);
            }
        }
        
        // Don't prompt for MFA if it was previously cancelled
        if (authTab.isMfaCancelled()) {
            montoyaApi.logging().logToOutput("Cognito Auth: MFA prompt was cancelled - skipping Authorization header");
            return RequestToBeSentAction.continueWith(requestToBeSent);
        }
        
        // Don't prompt for MFA if MFA prompts are disabled
        if (!authTab.isMfaPromptEnabled()) {
            if (!currentUser.hasValidToken()) {
                // Disable header injection when token is expired and MFA prompts are disabled
                authTab.disableHeaderInjection("Token expired and MFA prompts disabled - Header injection disabled");
                montoyaApi.logging().logToOutput("Cognito Auth: Token expired and MFA prompts disabled - Header injection disabled");
                return RequestToBeSentAction.continueWith(requestToBeSent);
            }
        }

        // Don't send a request if the token expired
        if (!currentUser.hasValidToken()) {
            if (authTab.isRefreshEnabled() && currentUser.getRefreshToken() != null && !currentUser.getRefreshToken().isEmpty()) {
                try {
                    authTab.performRefreshToken();
                } catch (Exception e) {
                    montoyaApi.logging().logToError("Cognito Auth: Refresh token failed: " + e.getMessage());
                    // Only prompt for MFA if prompts are enabled
                    if (!authTab.isMfaPromptEnabled()) {
                        // Disable header injection when refresh fails and MFA prompts are disabled
                        authTab.disableHeaderInjection("Token refresh failed and MFA prompts disabled - Header injection disabled");
                        montoyaApi.logging().logToOutput("Cognito Auth: Refresh failed and MFA prompts disabled - Header injection disabled");
                        return RequestToBeSentAction.continueWith(requestToBeSent);
                    }
                    String mfaToken = MfaPromptService.promptForMfaToken(currentUser.getUsername());
                    if (mfaToken == null || mfaToken.isEmpty()) {
                        // User cancelled the MFA prompt
                        authTab.setMfaCancelled(true);
                        montoyaApi.logging().logToOutput("Cognito Auth: MFA prompt cancelled - Header injection disabled");
                        return RequestToBeSentAction.continueWith(requestToBeSent);
                    }
                    try {
                        authTab.performReAuthentication(mfaToken);
                    } catch (Exception e2) {
                        montoyaApi.logging().logToError("Cognito Auth: Re-authentication failed: " + e2.getMessage());
                        return RequestToBeSentAction.continueWith(requestToBeSent);
                    }
                }
            } else {
                // Only prompt for MFA if prompts are enabled
                if (!authTab.isMfaPromptEnabled()) {
                    // Disable header injection when token is expired and MFA prompts are disabled
                    authTab.disableHeaderInjection("Token expired and MFA prompts disabled - Header injection disabled");
                    montoyaApi.logging().logToOutput("Cognito Auth: Token expired and MFA prompts disabled - Header injection disabled");
                    return RequestToBeSentAction.continueWith(requestToBeSent);
                }
                String mfaToken = MfaPromptService.promptForMfaToken(currentUser.getUsername());
                if (mfaToken == null || mfaToken.isEmpty()) {
                    // User cancelled the MFA prompt
                    authTab.setMfaCancelled(true);
                    montoyaApi.logging().logToOutput("Cognito Auth: MFA prompt cancelled - Header injection disabled");
                    return RequestToBeSentAction.continueWith(requestToBeSent);
                }
                
                try {
                    authTab.performReAuthentication(mfaToken);
                } catch (Exception e) {
                    montoyaApi.logging().logToError("Cognito Auth: Re-authentication failed: " + e.getMessage());
                    return RequestToBeSentAction.continueWith(requestToBeSent);
                }
            }
        }

        // add authorization header with current token to request
        String token = currentUser.getToken();
        if (token != null && !token.isEmpty()) {
            String prefix = currentUser.getPrefix();
            String authHeaderValue;
            if (prefix == null || prefix.trim().isEmpty()) {
                // No prefix - use token directly
                authHeaderValue = token;
            } else {
                authHeaderValue = prefix.trim() + " " + token;
            }
            return RequestToBeSentAction.continueWith(requestToBeSent.withUpdatedHeader("Authorization", authHeaderValue));
        }
        
        return RequestToBeSentAction.continueWith(requestToBeSent);
    }
    
    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        return ResponseReceivedAction.continueWith(responseReceived);
    }
}

