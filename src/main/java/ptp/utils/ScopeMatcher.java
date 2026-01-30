package ptp.utils;

import ptp.model.CognitoUser;

public class ScopeMatcher {
    
    public static boolean matchesScope(String url, String scope) {
        if (url == null || url.isEmpty() || scope == null || scope.trim().isEmpty()) {
            return false;
        }
        
        String urlLower = url.toLowerCase();
        String scopeValue = scope.trim().toLowerCase();
        
        try {
            java.net.URL urlObj = new java.net.URL(url);
            String requestHost = urlObj.getHost().toLowerCase();
            return requestHost.contains(scopeValue) || requestHost.endsWith("." + scopeValue);
        } catch (Exception e) {
            return urlLower.contains(scopeValue);
        }
    }
    
    public static CognitoUser findUserByScope(String url, java.util.List<CognitoUser> users) {
        if (url == null || url.isEmpty() || users == null) {
            return null;
        }
        
        for (CognitoUser user : users) {
            String userScope = user.getScope();
            if (userScope != null && !userScope.trim().isEmpty()) {
                if (matchesScope(url, userScope)) {
                    return user;
                }
            }
        }
        return null;
    }
}

