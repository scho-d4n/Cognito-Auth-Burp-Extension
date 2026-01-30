package ptp.cognito;

public class AuthenticationResult {
    private final String accessToken;
    private final String idToken;
    private final String refreshToken;
    private final long expiresIn;
    private final boolean usedDefaultExpiry;
    
    public AuthenticationResult(String accessToken, String idToken, String refreshToken, long expiresIn) {
        this(accessToken, idToken, refreshToken, expiresIn, false);
    }
    
    public AuthenticationResult(String accessToken, String idToken, String refreshToken, long expiresIn, boolean usedDefaultExpiry) {
        this.accessToken = accessToken;
        this.idToken = idToken;
        this.refreshToken = refreshToken;
        this.expiresIn = expiresIn;
        this.usedDefaultExpiry = usedDefaultExpiry;
    }
    
    public String getAccessToken() {
        return accessToken;
    }
    
    public String getIdToken() {
        return idToken;
    }
    
    public String getRefreshToken() {
        return refreshToken;
    }
    
    public long getExpiresIn() {
        return expiresIn;
    }
    
    public boolean isUsedDefaultExpiry() {
        return usedDefaultExpiry;
    }
}

