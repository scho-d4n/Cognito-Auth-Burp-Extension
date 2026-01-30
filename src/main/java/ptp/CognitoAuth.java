package ptp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import ptp.cognito.AuthService;
import ptp.ui.CognitoAuthTab;
import ptp.http.RequestHandler;

public class CognitoAuth implements BurpExtension {

    private MontoyaApi montoyaApi;
    private AuthService authService;
    private CognitoAuthTab authTab;
    private RequestHandler httpHandler;

    /**
     * Burp Extension main function
     *
     * @param montoyaApi: 
     */
    @Override
    public void initialize(MontoyaApi montoyaApi) {
        this.montoyaApi = montoyaApi;

        montoyaApi.extension().setName("Cognito-Auth");

        //prep and send Cognito Auth requests
        authService = new AuthService(montoyaApi);
        
        //Burp UI tab for the extension
        authTab = new CognitoAuthTab(montoyaApi, authService);
        
        //Intercept requests to attach sessions to
        httpHandler = new RequestHandler(montoyaApi, authTab);

        //Register the tab and the HTTP handler
        montoyaApi.userInterface().registerSuiteTab("Cognito Auth", authTab.getUiComponent());
        montoyaApi.http().registerHttpHandler(httpHandler);

        //Confirm extension was loaded successfully
        montoyaApi.logging().logToOutput("Cognito Auth extension loaded successfully");

        //clean up resources when the extension is unloaded
        this.montoyaApi.extension().registerUnloadingHandler(this::onUnload);
    }

    /**
     * Ensures that all background threads are terminated when extension is unloaded.
     */
    private void onUnload() {
        this.montoyaApi.logging().logToOutput("Unloading extension... Cleaning up resources.");
        if (authTab != null) {
            authTab.shutdown();
        }
    }
}