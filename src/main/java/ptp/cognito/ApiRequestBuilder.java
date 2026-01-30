package ptp.cognito;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import ptp.model.CognitoUser;
import ptp.utils.Constants;

public class ApiRequestBuilder {
    
    public static HttpRequest buildInitiateAuthRequest(CognitoUser user, String requestBody) {
        HttpService httpService = HttpService.httpService(user.getHost(), Constants.DEFAULT_HTTPS_PORT, true);
        return HttpRequest.httpRequest()
            .withService(httpService)
            .withMethod("POST")
            .withPath("/")
            .withHeader("Host", user.getHost())
            .withHeader("X-Amz-Target", Constants.COGNITO_API_TARGET + ".InitiateAuth")
            .withHeader("Content-Type", Constants.CONTENT_TYPE_JSON)
            .withBody(requestBody);
    }
    
    public static HttpRequest buildRespondToAuthChallengeRequest(CognitoUser user, String requestBody) {
        HttpService httpService = HttpService.httpService(user.getHost(), Constants.DEFAULT_HTTPS_PORT, true);
        return HttpRequest.httpRequest()
            .withService(httpService)
            .withMethod("POST")
            .withPath("/")
            .withHeader("Host", user.getHost())
            .withHeader("X-Amz-Target", Constants.COGNITO_API_TARGET + ".RespondToAuthChallenge")
            .withHeader("Content-Type", Constants.CONTENT_TYPE_JSON)
            .withBody(requestBody);
    }
}

