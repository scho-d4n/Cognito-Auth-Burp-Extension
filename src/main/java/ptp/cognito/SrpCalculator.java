package ptp.cognito;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class SrpCalculator {
    // SRP-6a constants (AWS Cognito uses these)
    private static final BigInteger N = new BigInteger(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
        16
    );
    
    private static final BigInteger g = BigInteger.valueOf(2);
    private static final BigInteger k = calculateK();
    
    private static BigInteger calculateK() {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] nBytes = N.toByteArray();
            byte[] gBytes = g.toByteArray();
            
            // Remove leading zero byte if present
            if (nBytes[0] == 0) {
                byte[] temp = new byte[nBytes.length - 1];
                System.arraycopy(nBytes, 1, temp, 0, temp.length);
                nBytes = temp;
            }
            if (gBytes[0] == 0) {
                byte[] temp = new byte[gBytes.length - 1];
                System.arraycopy(gBytes, 1, temp, 0, temp.length);
                gBytes = temp;
            }
            
            sha256.update(nBytes);
            sha256.update(gBytes);
            byte[] hash = sha256.digest();
            return new BigInteger(1, hash);
        } catch (Exception e) {
            return BigInteger.valueOf(3); // Fallback
        }
    }
    
    public static class SrpValues {
        private final BigInteger a;
        private final BigInteger A;
        
        public SrpValues(BigInteger a, BigInteger A) {
            this.a = a;
            this.A = A;
        }
        
        public BigInteger getA() {
            return A;
        }
        
        public BigInteger getPrivateKey() {
            return a;
        }
    }
    
    public static SrpValues generateA() {
        SecureRandom random = new SecureRandom();
        BigInteger a;
        do {
            a = new BigInteger(256, random);
        } while (a.compareTo(N) >= 0 || a.compareTo(BigInteger.ZERO) == 0);
        
        BigInteger A = g.modPow(a, N);
        return new SrpValues(a, A);
    }
    
    public static String calculatePasswordVerifier(
        BigInteger A,
        BigInteger B,
        BigInteger S,
        String username,
        String password,
        BigInteger salt,
        String secretBlockB64,
        String timestamp
    ) throws Exception {
        // Calculate K = H(S)
        BigInteger K = calculateK(S);
        byte[] kBytes = toUnsignedByteArray(K);
        
        // Calculate HMAC-SHA256 of (username + timestamp + secret block) with K
        // AWS Cognito format: HMAC-SHA256(K, username + timestamp + secret_block)
        Mac hmac = Mac.getInstance("HmacSHA256");
        SecretKeySpec keySpec = new SecretKeySpec(kBytes, "HmacSHA256");
        hmac.init(keySpec);
        
        // Concatenate username, timestamp, and secret block
        byte[] usernameBytes = username.getBytes(StandardCharsets.UTF_8);
        byte[] timestampBytes = timestamp.getBytes(StandardCharsets.UTF_8);
        byte[] secretBlock = Base64.getDecoder().decode(secretBlockB64);
        
        hmac.update(usernameBytes);
        hmac.update(timestampBytes);
        hmac.update(secretBlock);
        byte[] hmacBytes = hmac.doFinal();
        
        return Base64.getEncoder().encodeToString(hmacBytes);
    }
    
    public static BigInteger calculateS(
        BigInteger B,
        BigInteger k,
        BigInteger g,
        BigInteger x,
        BigInteger a,
        BigInteger u,
        BigInteger N
    ) {
        // S = (B - kg^x)^(a + ux) mod N
        BigInteger gx = g.modPow(x, N);
        BigInteger kgx = k.multiply(gx).mod(N);
        BigInteger BminusKgx = B.subtract(kgx).mod(N);
        
        BigInteger ux = u.multiply(x).mod(N);
        BigInteger aPlusUx = a.add(ux).mod(N);
        
        return BminusKgx.modPow(aPlusUx, N);
    }
    
    public static BigInteger calculateU(BigInteger A, BigInteger B) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] aBytes = toUnsignedByteArray(A);
        byte[] bBytes = toUnsignedByteArray(B);
        
        sha256.update(aBytes);
        sha256.update(bBytes);
        byte[] hash = sha256.digest();
        return new BigInteger(1, hash);
    }
    
    public static BigInteger calculateX(String username, String password, BigInteger salt) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        
        // X = H(salt || H(username || ":" || password))
        String userPass = username + ":" + password;
        byte[] userPassBytes = userPass.getBytes(StandardCharsets.UTF_8);
        byte[] userPassHash = sha256.digest(userPassBytes);
        
        byte[] saltBytes = toUnsignedByteArray(salt);
        sha256.update(saltBytes);
        sha256.update(userPassHash);
        byte[] xBytes = sha256.digest();
        
        return new BigInteger(1, xBytes);
    }
    
    public static BigInteger calculateK(BigInteger S) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] sBytes = toUnsignedByteArray(S);
        sha256.update(sBytes);
        byte[] kBytes = sha256.digest();
        return new BigInteger(1, kBytes);
    }
    
    private static byte[] toUnsignedByteArray(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes[0] == 0) {
            byte[] result = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, result, 0, result.length);
            return result;
        }
        return bytes;
    }
    
    public static String bigIntegerToHex(BigInteger value) {
        String hex = value.toString(16);
        // Ensure even length
        if (hex.length() % 2 != 0) {
            hex = "0" + hex;
        }
        return hex;
    }
    
    public static BigInteger hexToBigInteger(String hex) {
        return new BigInteger(hex, 16);
    }
    
    public static BigInteger getN() {
        return N;
    }
    
    public static BigInteger getG() {
        return g;
    }
    
    public static BigInteger getK() {
        return k;
    }
}

