package io.github.begdebekir.burp.sessionlifecycle;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Validation of the tab's settings, kept pure so it is unit tested and so the same messages are shown under the
 * fields (when a setting is saved or edited) and in the results table (when a check is skipped because of it).
 * Every method returns {@code null} when the value is usable.
 */
final class Validation {
    private Validation() {}

    private static final Pattern REQUEST_LINE = Pattern.compile("^[A-Za-z]+ \\S+ HTTP/\\d(\\.\\d)?$");

    /** {@code host[:port]} without scheme or path; an empty target is an error because every request needs one. */
    static String target(String raw) {
        String t = raw == null ? "" : raw.trim();
        if (t.isEmpty()) return "Target is empty: enter host[:port], e.g. app.example.com or 127.0.0.1:8080";
        if (t.contains("://") || t.contains("/") || t.chars().anyMatch(Character::isWhitespace))
            return "Target must be host[:port] without scheme, path or spaces (use the HTTPS box for https)";
        if (t.startsWith("[")) {                       // [IPv6]:port
            int end = t.indexOf(']');
            if (end < 0) return "Target: unclosed [ in IPv6 address";
            String rest = t.substring(end + 1);
            if (rest.isEmpty()) return null;
            if (!rest.startsWith(":")) return "Target: unexpected text after the IPv6 address";
            return port(rest.substring(1));
        }
        int colon = t.lastIndexOf(':');
        if (colon < 0) return null;
        if (colon == 0) return "Target: host is missing before the port";
        return port(t.substring(colon + 1));
    }

    private static String port(String p) {
        try {
            int n = Integer.parseInt(p.trim());
            return n >= 1 && n <= 65535 ? null : "Target: port must be between 1 and 65535";
        } catch (NumberFormatException e) {
            return "Target: port \"" + p + "\" is not a number";
        }
    }

    /** A raw request pasted into one of the text areas ({@code #} comment lines at the top are ignored). */
    static String request(String label, String raw, boolean required) {
        String r = SessionLifecycleExtension.stripComments(raw).trim();
        if (r.isEmpty()) return required ? label + " request is empty" : null;
        String first = r.split("\r?\n", 2)[0].trim();
        if (!REQUEST_LINE.matcher(first).matches())
            return label + " request: the first line must look like \"POST /path HTTP/1.1\" (found \"" + shorten(first) + "\")";
        return null;
    }

    /** The refresh request must carry a refresh_token for the rotation check to substitute minted tokens into it. */
    static String refresh(String raw) {
        String base = request("Refresh", raw, false);
        if (base != null) return base;
        String r = SessionLifecycleExtension.stripComments(raw);
        if (!r.isBlank() && !r.contains("refresh_token"))
            return "Refresh request has no refresh_token parameter, so the rotation check would be skipped";
        return null;
    }

    /** The optional expired JWT must be a JWT and must already be expired. */
    static String expiredToken(String raw, long nowSeconds) {
        String t = raw == null ? "" : raw.trim();
        if (t.isEmpty()) return null;
        JwtLite j = JwtLite.parse(t);
        if (j == null) j = JwtLite.firstIn(t);
        if (j == null) return "Expired JWT: not a JWT (expected header.payload.signature)";
        if (!j.hasExp()) return "Expired JWT: the token has no exp claim, so it never expires";
        if (!j.isExpired(nowSeconds)) return "Expired JWT: the token's exp is still in the future";
        return null;
    }

    /** Every problem in the settings, in field order (used by the save action and the results table). */
    static List<String> all(SessionLifecycleExtension.Settings s, long nowSeconds) {
        List<String> out = new ArrayList<>();
        add(out, target(s.target()));
        add(out, request("Login", s.login(), true));
        add(out, request("Probe", s.probe(), true));
        add(out, request("Logout", s.logout(), false));
        add(out, request("Password-change", s.passwordChange(), false));
        add(out, refresh(s.refresh()));
        add(out, expiredToken(s.expiredToken(), nowSeconds));
        return out;
    }

    private static void add(List<String> out, String p) { if (p != null) out.add(p); }

    private static String shorten(String s) { return s.length() <= 60 ? s : s.substring(0, 57) + "..."; }
}
