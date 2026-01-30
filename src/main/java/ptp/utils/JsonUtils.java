package ptp.utils;

public class JsonUtils {
    
    public static String escapeJson(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("\\", "\\\\")
                   .replace("\"", "\\\"")
                   .replace("\n", "\\n")
                   .replace("\r", "\\r")
                   .replace("\t", "\\t");
    }
    
    public static String unescapeJson(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("\\\"", "\"")
                   .replace("\\\\", "\\")
                   .replace("\\n", "\n")
                   .replace("\\r", "\r")
                   .replace("\\t", "\t");
    }
    
    public static String extractJsonValue(String json, String key) {
        return extractJsonValue(json, key, null);
    }
    
    public static String extractJsonValue(String json, String key, String parentKey) {
        try {
            String searchKey = "\"" + key + "\"";
            int startIdx;
            
            if (parentKey != null) {
                String parentSearch = "\"" + parentKey + "\"";
                int parentIdx = json.indexOf(parentSearch);
                if (parentIdx == -1) {
                    return null;
                }
                startIdx = json.indexOf(searchKey, parentIdx);
            } else {
                startIdx = json.indexOf(searchKey);
            }
            
            if (startIdx == -1) {
                return null;
            }
            
            int colonIdx = json.indexOf(":", startIdx);
            if (colonIdx == -1) {
                return null;
            }
            
            int valueStart = colonIdx + 1;
            while (valueStart < json.length() && Character.isWhitespace(json.charAt(valueStart))) {
                valueStart++;
            }
            
            if (valueStart >= json.length()) {
                return null;
            }
            
            if (json.charAt(valueStart) == '"') {
                int valueEnd = json.indexOf('"', valueStart + 1);
                while (valueEnd != -1 && json.charAt(valueEnd - 1) == '\\') {
                    valueEnd = json.indexOf('"', valueEnd + 1);
                }
                if (valueEnd == -1) {
                    return null;
                }
                String value = json.substring(valueStart + 1, valueEnd);
                return unescapeJson(value);
            } else {
                int valueEnd = valueStart;
                while (valueEnd < json.length() && 
                       json.charAt(valueEnd) != ',' && 
                       json.charAt(valueEnd) != '}' && 
                       json.charAt(valueEnd) != ']' &&
                       !Character.isWhitespace(json.charAt(valueEnd))) {
                    valueEnd++;
                }
                if (valueEnd > valueStart) {
                    return json.substring(valueStart, valueEnd).trim();
                }
            }
            
            return null;
        } catch (Exception e) {
            return null;
        }
    }
    
    public static String extractJsonField(String json, String fieldName) {
        String searchKey = "\"" + fieldName + "\"";
        int startIdx = json.indexOf(searchKey);
        if (startIdx == -1) {
            return null;
        }
        
        int colonIdx = json.indexOf(":", startIdx);
        if (colonIdx == -1) {
            return null;
        }
        
        int valueStart = colonIdx + 1;
        while (valueStart < json.length() && Character.isWhitespace(json.charAt(valueStart))) {
            valueStart++;
        }
        
        if (valueStart >= json.length()) {
            return null;
        }
        
        if (json.charAt(valueStart) == '"') {
            int valueEnd = json.indexOf('"', valueStart + 1);
            while (valueEnd != -1 && json.charAt(valueEnd - 1) == '\\') {
                valueEnd = json.indexOf('"', valueEnd + 1);
            }
            
            if (valueEnd == -1) {
                return null;
            }
            
            String value = json.substring(valueStart + 1, valueEnd);
            return unescapeJson(value);
        } else {
            int valueEnd = valueStart;
            while (valueEnd < json.length() &&
                   json.charAt(valueEnd) != ',' &&
                   json.charAt(valueEnd) != '}' &&
                   json.charAt(valueEnd) != ']' &&
                   !Character.isWhitespace(json.charAt(valueEnd))) {
                valueEnd++;
            }
            if (valueEnd > valueStart) {
                return json.substring(valueStart, valueEnd).trim();
            }
        }
        
        return null;
    }
}

