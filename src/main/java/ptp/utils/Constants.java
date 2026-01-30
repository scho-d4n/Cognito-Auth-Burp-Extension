package ptp.utils;

import java.awt.Color;

public class Constants {
    
    // Time constants (milliseconds)
    public static final long MFA_PROMPT_TIMEOUT_MS = 300000L; // 5 minutes
    public static final long TOKEN_REFRESH_THRESHOLD_MS = 120000L; // 2 minutes
    public static final long TOKEN_EXPIRATION_BUFFER_MS = 30000L; // 30 seconds
    
    // Default values
    public static final String DEFAULT_PREFIX = "Bearer";
    public static final String DEFAULT_SCOPE = "";
    public static final long DEFAULT_TOKEN_EXPIRES_IN_SECONDS = 900L; // 15 minutes
    
    // UI Colors
    public static final Color COLOR_PRIMARY = new Color(0xFF6633);
    public static final Color COLOR_SUCCESS = new Color(0, 128, 0);
    public static final Color COLOR_ERROR = new Color(255, 0, 0);
    public static final Color COLOR_GRAY = new Color(128, 128, 128);
    
    // Cognito API constants
    public static final String COGNITO_API_TARGET = "AWSCognitoIdentityProviderService";
    public static final String CONTENT_TYPE_JSON = "application/x-amz-json-1.1";
    public static final int DEFAULT_HTTPS_PORT = 443;
    
    // Challenge types
    public static final String CHALLENGE_SOFTWARE_TOKEN_MFA = "SOFTWARE_TOKEN_MFA";
    public static final String CHALLENGE_SMS_MFA = "SMS_MFA";
    public static final String CHALLENGE_PASSWORD_VERIFIER = "PASSWORD_VERIFIER";
    
    private Constants() {
        // Utility class - prevent instantiation
    }
}

