# Cognito Auth - Burp Suite Extension

A Burp Suite extension that automates AWS Cognito authentication with MFA support. The extension handles token management and automatically adds Authorization headers to your requests in Repeater, Intruder, and Scanner.



![Cognito-Auth](screenshots/Cognito-Auth.jpg)



## Contents

[TOC]

## Features

- **Multiple Authentication Flows**: 
  - `USER_PASSWORD_AUTH`: Standard username/password authentication with MFA support
  - `USER_SRP_AUTH`: Secure Remote Password (SRP-6a) protocol authentication
  - `CUSTOM_AUTH`: Planned for future release
- **Multiple User Management**: Store and switch between multiple user configurations
- **Automatic Token Injection**: Automatically adds Authorization headers to requests based on tool selection
- **Tool-Specific Control**: Fine-grained control over which Burp tools (Repeater, Intruder, Scanner) receive token injection
- **Token Refresh**: Optional automatic token refresh using refresh tokens (no MFA required)
- **Manual Refresh**: Refresh Session button to manually trigger token refresh
- **Proactive Token Refresh**: Background task checks and refreshes tokens every minute before expiry
- **Token Type Selection**: Choose between AccessToken or IdToken for Authorization header
- **Custom Authorization Prefix**: Configure custom prefixes for the Authorization header (default: "Bearer")
- **Scope Configuration**: Apply tokens to specific domains or use Burp's scope settings
- **Scope Auto-Select**: Automatically select user based on request URL scope matching
- **MFA Prompt Control**: Toggle to enable/disable MFA reauthentication prompts
- **Smart Header Injection**: Automatically disables header injection when tokens expire and MFA prompts are disabled
- **Import/Export**: Save and load user configurations to/from JSON files
- **Session Management**: Clear session tokens while keeping user credentials



## Installation

### Releases

Grab the latest version from the "releases" folder.



Load the JAR file in Burp Suite:

- Go to **Extensions** → **Installed**
- Click **Add**
- Select `build/libs/CognitoAuth.jar`



### Build from Source

Build the extension using Gradle:
```bash
./gradlew build

# The JAR will be created at: build/libs/CognitoAuth.jar
```



#### Requirements

- Burp Suite Professional (with Montoya API support)
- Java 11 or higher, ideally JDK 21
- Gradle 7.0 or higher, built with 8.10



#### Project Structure

The project is organized into the following packages:

- `ptp.cognito`: Core authentication logic (AuthService, ApiRequestBuilder, AuthFlow, etc.)
- `ptp.model`: Data models (CognitoUser)
- `ptp.ui`: User interface components (CognitoAuthTab)
- `ptp.http`: HTTP request handling (RequestHandler)
- `ptp.utils`: Utility classes (Constants, JsonUtils, MfaPromptService, ScopeMatcher)



## Usage

### Global Controls

At the top of the extension tab, you'll find toggle buttons:

**Left Side:**
- **ENABLE**: Enable/disable automatic header injection (must be enabled for tokens to be injected)
- **Auto-Refresh**: When enabled, automatically refreshes tokens using the refresh token (no MFA required)
- **MFA Prompts**: When enabled, prompts for MFA token when authentication is needed. When disabled, no prompts will appear and header injection will be automatically disabled if tokens expire.
- **Scope Auto-Select**: When enabled, automatically selects the appropriate user based on request URL scope matching, ignoring the manually selected user

**Right Side:**
- **Repeater**: Enable/disable token injection for Repeater requests
- **Intruder**: Enable/disable token injection for Intruder requests
- **Scanner**: Enable/disable token injection for Scanner requests



### Adding a User

1. Fill in the **Current User** configuration fields:
   - **Client ID**: Your Cognito App Client ID
   - **Secret**: Your Cognito App Client Secret
   - **Host**: Cognito host (e.g., `cognito-idp.us-east-1.amazonaws.com`)
   - **Username**: Your Cognito username
   - **Password**: Your Cognito password
   - **Scope**: Optional domain to limit token application (leave empty to use Burp scope)
   - **Prefix**: Authorization header prefix (default: "Bearer", leave empty for no prefix)
   - **AuthFlow**: Select authentication flow (USER_PASSWORD_AUTH, USER_SRP_AUTH, or CUSTOM_AUTH)
   - **Token Type**: Choose AccessToken or IdToken for Authorization header

2. Click **Add User** to save the configuration

3. The user will appear in the **User Management** table



### Authenticating

1. Select a user from the **User Management** table
2. Click **Select User** to load the user's configuration
3. Choose the **Token type** (AccessToken or IdToken) - this determines which token is used in the Authorization header
4. Click **Authenticate**
5. If MFA is required, you'll be prompted to enter the current MFA token
6. Once authenticated, the token status will appear in the **User Management** table with expiry countdown



### Manual Token Refresh

1. Select a user from the **User Management** table
2. Click **Refresh Session** to manually refresh the token
3. If refresh fails and MFA prompts are enabled, you'll be prompted to enter a new MFA token



### Automatic Token Refresh

- Enable the **"Auto-Refresh"** toggle button at the top
- The extension checks token expiry every minute and proactively refreshes tokens before they expire (within 2 minutes of expiry)
- When tokens expire, the extension will automatically refresh them using the refresh token
- No MFA token input required for refresh operations
- If refresh fails and MFA prompts are enabled, you'll be prompted to enter a new MFA token
- If refresh fails and MFA prompts are disabled, header injection will be automatically disabled



### Using Tokens in Requests

- Ensure **"ENABLE"** toggle is enabled
- Enable the appropriate tool toggles (Repeater, Intruder, Scanner) for the tools you want to inject tokens
- Configure your target scope in Burp Suite's **Target** tab (or set a user-specific scope)
- The extension automatically adds Authorization headers to requests from enabled tools
- If **Scope Auto-Select** is enabled, the extension will automatically match users based on request URL
- If a user-specific scope is configured, tokens are only applied to matching domains
- Tokens are automatically refreshed when expired (if Auto-Refresh is enabled)
- The selected token type (AccessToken or IdToken) is used in the Authorization header
- If the prefix is configured, it will be prepended to the token (e.g., "Bearer <token>")



### Copying Tokens

- Select a user from the **User Management** table
- Click **Copy Access Token**, **Copy Refresh Token**, or **Copy ID Token** to copy the respective token to clipboard
- Useful for manual testing or debugging



### Clearing Sessions

- Select a user from the **User Management** table
- Click **Clear Session** to remove tokens while keeping user credentials and configuration
- The user will remain in the table but will need to be re-authenticated



### MFA Prompt Behaviour

- **When "MFA Prompts" is ON**:
  - If a token expires and refresh fails, you'll be prompted to enter a new MFA token
  - If you click Cancel on the MFA prompt, header injection will be disabled to prevent repeated prompts
  - You can re-enable header injection manually or by successfully authenticating

- **When "MFA Prompts" is OFF**:
  - No MFA prompts will appear
  - If a token expires or refresh fails, header injection will be automatically disabled
  - The UI will clearly show the disabled state
  - You can manually re-enable header injection when ready



### Import/Export

- **Export**: Click **Export** to save all user configurations to a JSON file
- **Import**: Click **Import** to load user configurations from a JSON file
- Useful for sharing configurations or backing up your setup
- Exported data includes: username, password, clientId, secret, host, prefix, scope, useIdToken, and authFlow



### Authentication Flows

#### USER_PASSWORD_AUTH
Standard username/password authentication flow. Supports MFA challenges (SOFTWARE_TOKEN_MFA and SMS_MFA).



#### USER_SRP_AUTH

Secure Remote Password (SRP-6a) protocol authentication. Provides secure password authentication without sending the password over the network. Also supports MFA challenges.



#### CUSTOM_AUTH

Planned for future release. Will support custom authentication challenges.

