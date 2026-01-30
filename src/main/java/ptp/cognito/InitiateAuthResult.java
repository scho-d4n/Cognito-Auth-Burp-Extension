package ptp.cognito;

public class InitiateAuthResult {
    private final AuthenticationResult authenticationResult;
    private final String session;
    private final String challengeName;
    
    public InitiateAuthResult(AuthenticationResult authenticationResult, String session, String challengeName) {
        this.authenticationResult = authenticationResult;
        this.session = session;
        this.challengeName = challengeName;
    }
    
    public boolean hasAuthenticationResult() {
        return authenticationResult != null;
    }
    
    public AuthenticationResult getAuthenticationResult() {
        return authenticationResult;
    }
    
    public String getSession() {
        return session;
    }
    
    public String getChallengeName() {
        return challengeName;
    }
}

