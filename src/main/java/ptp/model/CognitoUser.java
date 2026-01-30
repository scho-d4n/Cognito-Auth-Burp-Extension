package ptp.model;

import java.util.concurrent.locks.ReentrantReadWriteLock;
import ptp.utils.Constants;
import ptp.cognito.AuthFlow;

public class CognitoUser {
    private final String username;
    private String password;
    private final String clientId;
    private final String secret;
    private final String host;
    private String mfaToken;
    private String prefix;
    private String scope;
    private boolean useIdToken; // true = use IdToken, false = use AccessToken
    private AuthFlow authFlow;
    
    private String accessToken;
    private String idToken;
    private String refreshToken;
    private long expiresAt;
    
    private final ReentrantReadWriteLock tokenLock = new ReentrantReadWriteLock();
    private final ReentrantReadWriteLock configLock = new ReentrantReadWriteLock();
    
    public CognitoUser(String username, String password, String clientId, String secret, String host) {
        this.username = username;
        this.password = password;
        this.clientId = clientId;
        this.secret = secret;
        this.host = host;
        this.prefix = Constants.DEFAULT_PREFIX;
        this.scope = Constants.DEFAULT_SCOPE;
        this.useIdToken = false; // Default to AccessToken
        this.authFlow = AuthFlow.USER_PASSWORD_AUTH; // Default for backward compatibility
        this.expiresAt = 0;
    }
    
    public String getUsername() {
        return username;
    }
    
    public String getPassword() {
        configLock.readLock().lock();
        try {
            return password;
        } finally {
            configLock.readLock().unlock();
        }
    }
    
    public void setPassword(String password) {
        configLock.writeLock().lock();
        try {
            this.password = password;
        } finally {
            configLock.writeLock().unlock();
        }
    }
    
    public String getClientId() {
        return clientId;
    }
    
    public String getSecret() {
        return secret;
    }
    
    public String getHost() {
        return host;
    }
    
    public String getMfaToken() {
        configLock.readLock().lock();
        try {
            return mfaToken;
        } finally {
            configLock.readLock().unlock();
        }
    }
    
    public void setMfaToken(String mfaToken) {
        configLock.writeLock().lock();
        try {
            this.mfaToken = mfaToken;
        } finally {
            configLock.writeLock().unlock();
        }
    }
    
    public String getPrefix() {
        configLock.readLock().lock();
        try {
            return prefix != null ? prefix : "Bearer";
        } finally {
            configLock.readLock().unlock();
        }
    }
    
    public void setPrefix(String prefix) {
        configLock.writeLock().lock();
        try {
            this.prefix = prefix;
        } finally {
            configLock.writeLock().unlock();
        }
    }
    
    public String getScope() {
        configLock.readLock().lock();
        try {
            return scope;
        } finally {
            configLock.readLock().unlock();
        }
    }
    
    public void setScope(String scope) {
        configLock.writeLock().lock();
        try {
            this.scope = scope;
        } finally {
            configLock.writeLock().unlock();
        }
    }
    
    public boolean isUseIdToken() {
        configLock.readLock().lock();
        try {
            return useIdToken;
        } finally {
            configLock.readLock().unlock();
        }
    }
    
    public void setUseIdToken(boolean useIdToken) {
        configLock.writeLock().lock();
        try {
            this.useIdToken = useIdToken;
        } finally {
            configLock.writeLock().unlock();
        }
    }
    
    public AuthFlow getAuthFlow() {
        configLock.readLock().lock();
        try {
            return authFlow;
        } finally {
            configLock.readLock().unlock();
        }
    }
    
    public void setAuthFlow(AuthFlow authFlow) {
        configLock.writeLock().lock();
        try {
            this.authFlow = authFlow;
        } finally {
            configLock.writeLock().unlock();
        }
    }
    
    public String getToken() {
        configLock.readLock().lock();
        try {
            boolean useId = useIdToken;
            return useId ? getIdToken() : getAccessToken();
        } finally {
            configLock.readLock().unlock();
        }
    }
    
    public void setTokens(String accessToken, String idToken, String refreshToken, long expiresInSeconds) {
        tokenLock.writeLock().lock();
        try {
            this.accessToken = accessToken;
            this.idToken = idToken;
            this.refreshToken = refreshToken;
            this.expiresAt = System.currentTimeMillis() + (expiresInSeconds * 1000);
        } finally {
            tokenLock.writeLock().unlock();
        }
    }
    
    private String extractCognitoUsernameFromIdToken(String idToken) {
        if (idToken == null || idToken.isEmpty()) {
            return null;
        }
        return extractFieldFromJwt(idToken, "cognito:username");
    }
    
    private String extractCognitoUsernameFromAccessToken(String accessToken) {
        if (accessToken == null || accessToken.isEmpty()) {
            return null;
        }
        return extractFieldFromJwt(accessToken, "username");
    }
    
    private String extractFieldFromJwt(String jwt, String fieldName) {
        if (jwt == null || jwt.isEmpty() || fieldName == null || fieldName.isEmpty()) {
            return null;
        }
        
        try {
            // JWT format: header.payload.signature
            String[] parts = jwt.split("\\.");
            if (parts.length < 2) {
                return null;
            }
            
            // Decode payload (base64url)
            String payload = parts[1];
            
            // Add padding if needed (base64url padding)
            int remainder = payload.length() % 4;
            if (remainder > 0) {
                payload = payload + "====".substring(0, 4 - remainder);
            }
            payload = payload.replace('-', '+').replace('_', '/');
            
            // Decode base64
            byte[] decoded = java.util.Base64.getDecoder().decode(payload);
            String jsonPayload = new String(decoded, java.nio.charset.StandardCharsets.UTF_8);
            
            // Extract field value using native string parsing
            // Look for: "fieldName":"value"
            String searchPattern = "\"" + fieldName + "\"\\s*:\\s*\"([^\"]+)\"";
            java.util.regex.Pattern pattern = java.util.regex.Pattern.compile(searchPattern);
            java.util.regex.Matcher matcher = pattern.matcher(jsonPayload);
            
            if (matcher.find()) {
                return matcher.group(1);
            }
            
            return null;
        } catch (Exception e) {
            return null;
        }
    }
    
    public String getAccessToken() {
        tokenLock.readLock().lock();
        try {
            return accessToken;
        } finally {
            tokenLock.readLock().unlock();
        }
    }
    
    public String getIdToken() {
        tokenLock.readLock().lock();
        try {
            return idToken;
        } finally {
            tokenLock.readLock().unlock();
        }
    }
    
    public String getRefreshToken() {
        tokenLock.readLock().lock();
        try {
            return refreshToken;
        } finally {
            tokenLock.readLock().unlock();
        }
    }
    
    public long getExpiresAt() {
        tokenLock.readLock().lock();
        try {
            return expiresAt;
        } finally {
            tokenLock.readLock().unlock();
        }
    }
    
    public boolean isTokenExpired() {
        tokenLock.readLock().lock();
        try {
            return System.currentTimeMillis() >= (expiresAt - Constants.TOKEN_EXPIRATION_BUFFER_MS);
        } finally {
            tokenLock.readLock().unlock();
        }
    }
    
    public boolean hasValidToken() {
        configLock.readLock().lock();
        boolean useId;
        try {
            useId = useIdToken;
        } finally {
            configLock.readLock().unlock();
        }
        
        tokenLock.readLock().lock();
        try {
            String token = useId ? idToken : accessToken;
            return token != null && !token.isEmpty() && !isTokenExpired();
        } finally {
            tokenLock.readLock().unlock();
        }
    }
    
    public String getCognitoUsername() {
        tokenLock.readLock().lock();
        try {
            // Get tokens through getters to ensure we have the latest values
            String currentIdToken = this.idToken;
            String currentAccessToken = this.accessToken;
            
            // Always extract on-demand from current tokens
            String extracted = extractCognitoUsernameFromIdToken(currentIdToken);
            if (extracted == null || extracted.isEmpty()) {
                extracted = extractCognitoUsernameFromAccessToken(currentAccessToken);
            }
            return extracted;
        } finally {
            tokenLock.readLock().unlock();
        }
    }
    
    public void clearTokens() {
        tokenLock.writeLock().lock();
        try {
            this.accessToken = null;
            this.idToken = null;
            this.refreshToken = null;
            this.expiresAt = 0;
        } finally {
            tokenLock.writeLock().unlock();
        }
    }
}

