package ptp.utils;

import javax.swing.*;
import ptp.utils.Constants;
import java.util.concurrent.atomic.AtomicReference;

public class MfaPromptService {
    
    public static String promptForMfaToken(String username, String message) {
        final AtomicReference<String> mfaToken = new AtomicReference<>();
        final Object lock = new Object();
        
        SwingUtilities.invokeLater(() -> {
            String promptMessage = message != null ? message : 
                "Token expired. Please enter current MFA token for user: " + username;
            String token = JOptionPane.showInputDialog(
                null,
                promptMessage,
                "Cognito Auth - MFA Token Required",
                JOptionPane.QUESTION_MESSAGE
            );
            mfaToken.set(token);
            synchronized (lock) {
                lock.notify();
            }
        });
        
        synchronized (lock) {
            try {
                lock.wait(Constants.MFA_PROMPT_TIMEOUT_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        
        return mfaToken.get();
    }
    
    public static String promptForMfaToken(String username) {
        return promptForMfaToken(username, null);
    }
}

