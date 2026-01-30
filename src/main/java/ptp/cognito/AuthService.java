package ptp.cognito;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import ptp.utils.Constants;
import ptp.model.CognitoUser;
import ptp.utils.JsonUtils;

import java.math.BigInteger;
import java.util.concurrent.locks.ReentrantLock;

public class AuthService {
    private final MontoyaApi montoyaApi;
    private final ReentrantLock authLock = new ReentrantLock();
    
    public AuthService(MontoyaApi montoyaApi) {
        this.montoyaApi = montoyaApi;
    }
    
    public AuthenticationResult authenticate(CognitoUser user, String mfaToken) throws AuthenticationException {
        authLock.lock();
        try {
            AuthFlow authFlow = user.getAuthFlow();
            if (authFlow == null) {
                authFlow = AuthFlow.USER_PASSWORD_AUTH; // Default
            }
            
            switch (authFlow) {
                case USER_PASSWORD_AUTH:
                    return authenticateWithPassword(user, mfaToken);
                case USER_SRP_AUTH:
                    return authenticateWithSrp(user, mfaToken);
                case CUSTOM_AUTH:
                    throw new AuthenticationException("CUSTOM_AUTH is not yet implemented.");
                default:
                    throw new AuthenticationException("Unknown authentication flow: " + authFlow);
            }
        } finally {
            authLock.unlock();
        }
    }
    
    public boolean requiresMfa(CognitoUser user) throws AuthenticationException {
        authLock.lock();
        try {
            AuthFlow authFlow = user.getAuthFlow();
            if (authFlow == null) {
                authFlow = AuthFlow.USER_PASSWORD_AUTH;
            }
            
            // For SRP, we can't easily check without starting the flow
            // So we'll attempt InitiateAuth and see if we get a challenge
            if (authFlow == AuthFlow.USER_SRP_AUTH) {
                // For SRP, we need to generate SRP_A first
                // Since we can't know if MFA is needed without completing SRP flow,
                // we'll assume MFA might be needed and let the authentication flow handle it
                // Return false here - the authenticate method will handle MFA prompting
                return false;
            }
            
            String secretHash = SecretHashGenerator.generateSecretHash(
                user.getUsername(),
                user.getClientId(),
                user.getSecret()
            );
            
            InitiateAuthResult initiateResult = initiateAuth(user, secretHash);
            return !initiateResult.hasAuthenticationResult(); // If no direct tokens, MFA is required
        } finally {
            authLock.unlock();
        }
    }
    
    private AuthenticationResult authenticateWithPassword(CognitoUser user, String mfaToken) throws AuthenticationException {
        String secretHash = SecretHashGenerator.generateSecretHash(
            user.getUsername(),
            user.getClientId(),
            user.getSecret()
        );
        
        InitiateAuthResult initiateResult = initiateAuth(user, secretHash);
        
        // Check if we got tokens directly (no MFA required)
        if (initiateResult.hasAuthenticationResult()) {
            return initiateResult.getAuthenticationResult();
        }
        
        // Otherwise, we have a challenge - proceed with RespondToAuthChallenge
        if (initiateResult.getSession() == null || initiateResult.getSession().isEmpty()) {
            throw new AuthenticationException("No Session token in InitiateAuth response");
        }
        
        return respondToAuthChallenge(user, secretHash, initiateResult.getSession(), mfaToken);
    }
    
    private AuthenticationResult authenticateWithSrp(CognitoUser user, String mfaToken) throws AuthenticationException {
        try {
            String secretHash = SecretHashGenerator.generateSecretHash(
                user.getUsername(),
                user.getClientId(),
                user.getSecret()
            );
            
            // Step 1: Generate SRP_A
            SrpCalculator.SrpValues srpValues = SrpCalculator.generateA();
            String srpAHex = SrpCalculator.bigIntegerToHex(srpValues.getA());
            
            // Step 2: Send InitiateAuth with USER_SRP_AUTH
            String requestBody = String.format(
                "{\"AuthParameters\":{\"USERNAME\":\"%s\",\"SRP_A\":\"%s\"},\"AuthFlow\":\"USER_SRP_AUTH\",\"ClientId\":\"%s\"}",
                JsonUtils.escapeJson(user.getUsername()),
                JsonUtils.escapeJson(srpAHex),
                JsonUtils.escapeJson(user.getClientId())
            );
            
            HttpRequest request = ApiRequestBuilder.buildInitiateAuthRequest(user, requestBody);
            
            HttpResponse response = montoyaApi.http().sendRequest(request).response();
            
            if (response.statusCode() != 200) {
                throw new AuthenticationException("InitiateAuth (SRP) failed with status: " + response.statusCode() + 
                    ", body: " + response.bodyToString());
            }
            
            String responseBody = response.bodyToString();
            
            // Check if we got tokens directly (unlikely for SRP, but handle it)
            String accessToken = JsonUtils.extractJsonValue(responseBody, "AccessToken", "AuthenticationResult");
            if (accessToken != null && !accessToken.isEmpty()) {
                String idToken = JsonUtils.extractJsonValue(responseBody, "IdToken", "AuthenticationResult");
                String refreshToken = JsonUtils.extractJsonValue(responseBody, "RefreshToken", "AuthenticationResult");
                String expiresInStr = JsonUtils.extractJsonValue(responseBody, "ExpiresIn", "AuthenticationResult");
                boolean usedDefault = false;
                long expiresIn;
                if (expiresInStr != null && !expiresInStr.isEmpty()) {
                    try {
                        expiresIn = Long.parseLong(expiresInStr);
                    } catch (NumberFormatException e) {
                        montoyaApi.logging().logToOutput("Cognito Auth: Failed to parse ExpiresIn value: " + expiresInStr + ", using default");
                        expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                        usedDefault = true;
                    }
                } else {
                    montoyaApi.logging().logToOutput("Cognito Auth: ExpiresIn not found in SRP InitiateAuth response, using default (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                    expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                    usedDefault = true;
                }
                return new AuthenticationResult(accessToken, idToken, refreshToken, expiresIn, usedDefault);
            }
            
            // Step 3: Extract challenge parameters
            String session = JsonUtils.extractJsonValue(responseBody, "Session");
            String challengeName = JsonUtils.extractJsonValue(responseBody, "ChallengeName");
            String srpBHex = JsonUtils.extractJsonValue(responseBody, "SRP_B", "ChallengeParameters");
            String saltHex = JsonUtils.extractJsonValue(responseBody, "SALT", "ChallengeParameters");
            String secretBlockB64 = JsonUtils.extractJsonValue(responseBody, "SECRET_BLOCK", "ChallengeParameters");
            
            if (session == null || session.isEmpty()) {
                throw new AuthenticationException("No Session token in SRP InitiateAuth response");
            }
            
            if (srpBHex == null || saltHex == null) {
                throw new AuthenticationException("Missing SRP_B or SALT in challenge response");
            }
            
            // Step 4: Calculate SRP values
            BigInteger B = SrpCalculator.hexToBigInteger(srpBHex);
            BigInteger salt = SrpCalculator.hexToBigInteger(saltHex);
            BigInteger A = srpValues.getA();
            BigInteger a = srpValues.getPrivateKey();
            
            // Calculate x = H(salt || H(username || ":" || password))
            BigInteger x = SrpCalculator.calculateX(user.getUsername(), user.getPassword(), salt);
            
            // Calculate u = H(A || B)
            BigInteger u = SrpCalculator.calculateU(A, B);
            
            // Calculate S = (B - kg^x)^(a + ux) mod N
            BigInteger S = SrpCalculator.calculateS(B, SrpCalculator.getK(), SrpCalculator.getG(), x, a, u, SrpCalculator.getN());
            
            // Calculate password verifier (HMAC of secret block with K)
            if (secretBlockB64 == null || secretBlockB64.isEmpty()) {
                throw new AuthenticationException("SECRET_BLOCK is required for SRP authentication");
            }
            
            // Step 5: Send RespondToAuthChallenge with PASSWORD_VERIFIER
            String timestamp = String.valueOf(System.currentTimeMillis() / 1000);
            String passwordVerifier = SrpCalculator.calculatePasswordVerifier(A, B, S, user.getUsername(), user.getPassword(), salt, secretBlockB64, timestamp);
            String challengeRequestBody = String.format(
                "{\"ChallengeName\":\"%s\",\"ClientId\":\"%s\",\"ChallengeResponses\":{\"USERNAME\":\"%s\",\"PASSWORD_CLAIM_SECRET_BLOCK\":\"%s\",\"PASSWORD_CLAIM_SIGNATURE\":\"%s\",\"TIMESTAMP\":\"%s\"},\"Session\":\"%s\"}",
                Constants.CHALLENGE_PASSWORD_VERIFIER,
                JsonUtils.escapeJson(user.getClientId()),
                JsonUtils.escapeJson(user.getUsername()),
                JsonUtils.escapeJson(secretBlockB64),
                JsonUtils.escapeJson(passwordVerifier),
                JsonUtils.escapeJson(timestamp),
                JsonUtils.escapeJson(session)
            );
            
            HttpRequest challengeRequest = ApiRequestBuilder.buildRespondToAuthChallengeRequest(user, challengeRequestBody);
            
            HttpResponse challengeResponse = montoyaApi.http().sendRequest(challengeRequest).response();
            
            if (challengeResponse.statusCode() != 200) {
                throw new AuthenticationException("RespondToAuthChallenge (SRP) failed with status: " + challengeResponse.statusCode() + 
                    ", body: " + challengeResponse.bodyToString());
            }
            
            String challengeResponseBody = challengeResponse.bodyToString();
            
            // Check if we got tokens or another challenge (e.g., MFA)
            accessToken = JsonUtils.extractJsonValue(challengeResponseBody, "AccessToken", "AuthenticationResult");
            if (accessToken != null && !accessToken.isEmpty()) {
                // Success - got tokens
                String idToken = JsonUtils.extractJsonValue(challengeResponseBody, "IdToken", "AuthenticationResult");
                String refreshToken = JsonUtils.extractJsonValue(challengeResponseBody, "RefreshToken", "AuthenticationResult");
                String expiresInStr = JsonUtils.extractJsonValue(challengeResponseBody, "ExpiresIn", "AuthenticationResult");
                boolean usedDefault = false;
                long expiresIn;
                if (expiresInStr != null && !expiresInStr.isEmpty()) {
                    try {
                        expiresIn = Long.parseLong(expiresInStr);
                    } catch (NumberFormatException e) {
                        montoyaApi.logging().logToOutput("Cognito Auth: Failed to parse ExpiresIn value: " + expiresInStr + ", using default");
                        expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                        usedDefault = true;
                    }
                } else {
                    montoyaApi.logging().logToOutput("Cognito Auth: ExpiresIn not found in SRP challenge response, using default (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                    expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                    usedDefault = true;
                }
                return new AuthenticationResult(accessToken, idToken, refreshToken, expiresIn, usedDefault);
            }
            
            // Check for additional challenge (e.g., MFA)
            String nextChallengeName = JsonUtils.extractJsonValue(challengeResponseBody, "ChallengeName");
            String nextSession = JsonUtils.extractJsonValue(challengeResponseBody, "Session");
            
            if (Constants.CHALLENGE_SOFTWARE_TOKEN_MFA.equals(nextChallengeName) || 
                Constants.CHALLENGE_SMS_MFA.equals(nextChallengeName)) {
                // Handle MFA challenge
                if (mfaToken == null || mfaToken.isEmpty()) {
                    throw new AuthenticationException("MFA token required for SRP authentication");
                }
                return respondToAuthChallenge(user, secretHash, nextSession, mfaToken);
            }
            
            throw new AuthenticationException("Unexpected challenge after SRP: " + nextChallengeName);
            
        } catch (AuthenticationException e) {
            throw e;
        } catch (Exception e) {
            throw new AuthenticationException("Failed to authenticate with SRP: " + e.getMessage(), e);
        }
    }
    
    public AuthenticationResult refreshToken(CognitoUser user) throws AuthenticationException {
        authLock.lock();
        try {
            String refreshToken = user.getRefreshToken();
            if (refreshToken == null || refreshToken.isEmpty()) {
                throw new AuthenticationException("No refresh token available");
            }
            
            // Extract Cognito username on-demand from current tokens
            String cognitoUsername = user.getCognitoUsername();
            if (cognitoUsername == null || cognitoUsername.isEmpty()) {
                throw new AuthenticationException("Unable to extract Cognito username from tokens. No active session or tokens are invalid.");
            }
            
            String secretHash = SecretHashGenerator.generateSecretHash(
                cognitoUsername,
                user.getClientId(),
                user.getSecret()
            );
            
            String requestBody = String.format(
                "{\"AuthParameters\":{\"REFRESH_TOKEN\":\"%s\",\"SECRET_HASH\":\"%s\",\"USERNAME\":\"%s\"},\"AuthFlow\":\"REFRESH_TOKEN_AUTH\",\"ClientId\":\"%s\"}",
                JsonUtils.escapeJson(refreshToken),
                JsonUtils.escapeJson(secretHash),
                JsonUtils.escapeJson(cognitoUsername),
                JsonUtils.escapeJson(user.getClientId())
            );
            
            HttpRequest request = ApiRequestBuilder.buildInitiateAuthRequest(user, requestBody);
            
            HttpResponse response = montoyaApi.http().sendRequest(request).response();
            
            if (response.statusCode() != 200) {
                throw new AuthenticationException("RefreshToken failed with status: " + response.statusCode() + 
                    ", body: " + response.bodyToString());
            }
            
            String responseBody = response.bodyToString();
            String accessToken = JsonUtils.extractJsonValue(responseBody, "AccessToken", "AuthenticationResult");
            String idToken = JsonUtils.extractJsonValue(responseBody, "IdToken", "AuthenticationResult");
            String newRefreshToken = JsonUtils.extractJsonValue(responseBody, "RefreshToken", "AuthenticationResult");
            String expiresInStr = JsonUtils.extractJsonValue(responseBody, "ExpiresIn", "AuthenticationResult");
            
            if (accessToken == null || accessToken.isEmpty()) {
                throw new AuthenticationException("No AccessToken in RefreshToken response");
            }
            
            boolean usedDefault = false;
            long expiresIn;
            if (expiresInStr != null && !expiresInStr.isEmpty()) {
                try {
                    expiresIn = Long.parseLong(expiresInStr);
                } catch (NumberFormatException e) {
                    montoyaApi.logging().logToOutput("Cognito Auth: Failed to parse ExpiresIn value: " + expiresInStr + ", using default");
                    expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                    usedDefault = true;
                }
            } else {
                montoyaApi.logging().logToOutput("Cognito Auth: ExpiresIn not found in refresh token response, using default (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                usedDefault = true;
            }
            
            if (newRefreshToken == null || newRefreshToken.isEmpty()) {
                newRefreshToken = refreshToken;
            }
            
            return new AuthenticationResult(accessToken, idToken, newRefreshToken, expiresIn, usedDefault);
        } catch (Exception e) {
            if (e instanceof AuthenticationException) {
                throw e;
            }
            throw new AuthenticationException("Failed to refresh token: " + e.getMessage(), e);
        } finally {
            authLock.unlock();
        }
    }
    
    private InitiateAuthResult initiateAuth(CognitoUser user, String secretHash) throws AuthenticationException {
        try {
            AuthFlow authFlow = user.getAuthFlow();
            if (authFlow == null) {
                authFlow = AuthFlow.USER_PASSWORD_AUTH;
            }
            
            String requestBody;
            if (authFlow == AuthFlow.USER_PASSWORD_AUTH) {
                requestBody = String.format(
                    "{\"AuthParameters\":{\"USERNAME\":\"%s\",\"PASSWORD\":\"%s\",\"SECRET_HASH\":\"%s\"},\"AuthFlow\":\"USER_PASSWORD_AUTH\",\"ClientId\":\"%s\"}",
                    JsonUtils.escapeJson(user.getUsername()),
                    JsonUtils.escapeJson(user.getPassword()),
                    JsonUtils.escapeJson(secretHash),
                    JsonUtils.escapeJson(user.getClientId())
                );
            } else if (authFlow == AuthFlow.USER_SRP_AUTH) {
                // SRP is handled in authenticateWithSrp method, not here
                throw new AuthenticationException("USER_SRP_AUTH should be handled by authenticateWithSrp method");
            } else if (authFlow == AuthFlow.CUSTOM_AUTH) {
                throw new AuthenticationException("CUSTOM_AUTH not yet implemented");
            } else {
                throw new AuthenticationException("Unknown auth flow: " + authFlow);
            }
            
            HttpRequest request = ApiRequestBuilder.buildInitiateAuthRequest(user, requestBody);
            
            HttpResponse response = montoyaApi.http().sendRequest(request).response();
            
            if (response.statusCode() != 200) {
                throw new AuthenticationException("InitiateAuth failed with status: " + response.statusCode() + 
                    ", body: " + response.bodyToString());
            }
            
            String responseBody = response.bodyToString();
            
            // Check if we got AuthenticationResult directly (no challenge)
            String accessToken = JsonUtils.extractJsonValue(responseBody, "AccessToken", "AuthenticationResult");
            if (accessToken != null && !accessToken.isEmpty()) {
                // Direct token response - no challenge
                String idToken = JsonUtils.extractJsonValue(responseBody, "IdToken", "AuthenticationResult");
                String refreshToken = JsonUtils.extractJsonValue(responseBody, "RefreshToken", "AuthenticationResult");
                String expiresInStr = JsonUtils.extractJsonValue(responseBody, "ExpiresIn", "AuthenticationResult");
                boolean usedDefault = false;
                long expiresIn;
                if (expiresInStr != null && !expiresInStr.isEmpty()) {
                    try {
                        expiresIn = Long.parseLong(expiresInStr);
                    } catch (NumberFormatException e) {
                        montoyaApi.logging().logToOutput("Cognito Auth: Failed to parse ExpiresIn value: " + expiresInStr + ", using default");
                        expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                        usedDefault = true;
                    }
                } else {
                    montoyaApi.logging().logToOutput("Cognito Auth: ExpiresIn not found in InitiateAuth response, using default (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                    expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                    usedDefault = true;
                }
                
                AuthenticationResult authResult = new AuthenticationResult(accessToken, idToken, refreshToken, expiresIn, usedDefault);
                return new InitiateAuthResult(authResult, null, null);
            }
            
            // Challenge response
            String session = JsonUtils.extractJsonValue(responseBody, "Session");
            String challengeName = JsonUtils.extractJsonValue(responseBody, "ChallengeName");
            
            return new InitiateAuthResult(null, session, challengeName);
        } catch (Exception e) {
            if (e instanceof AuthenticationException) {
                throw e;
            }
            throw new AuthenticationException("Failed to initiate auth: " + e.getMessage(), e);
        }
    }
    
    private AuthenticationResult respondToAuthChallenge(CognitoUser user, String secretHash, String session, String mfaToken) throws AuthenticationException {
        try {
            String requestBody = String.format(
                "{\"ChallengeName\":\"%s\",\"ClientId\":\"%s\",\"ChallengeResponses\":{\"USERNAME\":\"%s\",\"SECRET_HASH\":\"%s\",\"SOFTWARE_TOKEN_MFA_CODE\":\"%s\"},\"Session\":\"%s\"}",
                Constants.CHALLENGE_SOFTWARE_TOKEN_MFA,
                JsonUtils.escapeJson(user.getClientId()),
                JsonUtils.escapeJson(user.getUsername()),
                JsonUtils.escapeJson(secretHash),
                JsonUtils.escapeJson(mfaToken),
                JsonUtils.escapeJson(session)
            );
            
            HttpRequest request = ApiRequestBuilder.buildRespondToAuthChallengeRequest(user, requestBody);
            
            HttpResponse response = montoyaApi.http().sendRequest(request).response();
            
            if (response.statusCode() != 200) {
                throw new AuthenticationException("RespondToAuthChallenge failed with status: " + response.statusCode() + 
                    ", body: " + response.bodyToString());
            }
            
            String responseBody = response.bodyToString();
            String accessToken = JsonUtils.extractJsonValue(responseBody, "AccessToken", "AuthenticationResult");
            String idToken = JsonUtils.extractJsonValue(responseBody, "IdToken", "AuthenticationResult");
            String refreshToken = JsonUtils.extractJsonValue(responseBody, "RefreshToken", "AuthenticationResult");
            String expiresInStr = JsonUtils.extractJsonValue(responseBody, "ExpiresIn", "AuthenticationResult");
            
            if (accessToken == null || accessToken.isEmpty()) {
                throw new AuthenticationException("No AccessToken in RespondToAuthChallenge response");
            }
            
            boolean usedDefault = false;
            long expiresIn;
            if (expiresInStr != null && !expiresInStr.isEmpty()) {
                try {
                    expiresIn = Long.parseLong(expiresInStr);
                } catch (NumberFormatException e) {
                    montoyaApi.logging().logToOutput("Cognito Auth: Failed to parse ExpiresIn value: " + expiresInStr + ", using default");
                    expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                    usedDefault = true;
                }
            } else {
                montoyaApi.logging().logToOutput("Cognito Auth: ExpiresIn not found in RespondToAuthChallenge response, using default (" + Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS + " seconds)");
                expiresIn = Constants.DEFAULT_TOKEN_EXPIRES_IN_SECONDS;
                usedDefault = true;
            }
            
            return new AuthenticationResult(accessToken, idToken, refreshToken, expiresIn, usedDefault);
        } catch (Exception e) {
            if (e instanceof AuthenticationException) {
                throw e;
            }
            throw new AuthenticationException("Failed to respond to auth challenge: " + e.getMessage(), e);
        }
    }
    
}

