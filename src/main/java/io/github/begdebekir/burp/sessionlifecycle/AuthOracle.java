package io.github.begdebekir.burp.sessionlifecycle;

import io.github.begdebekir.burp.common.Similarity;

/**
 * The authentication oracle: decide whether a probe response represents an <em>authenticated</em> or an
 * <em>unauthenticated</em> session, by comparing it against two calibrated reference responses — one taken with a
 * known-good session (authenticated) and one with the session stripped (unauthenticated). A status code alone is
 * never trusted; the body is compared too, with volatile tokens ignored (see {@link Similarity}). This is the single
 * source of truth that every lifecycle check uses to answer "does this still work?", so it is kept pure and unit
 * tested in isolation.
 */
public final class AuthOracle {

    /** Minimum similarity to treat a response body as "the same page" as a reference. */
    static final double MATCH = 0.60;
    /** How much closer to one reference than the other a body must be when status codes do not decide it. */
    static final double MARGIN = 0.15;

    public enum Auth { AUTHENTICATED, UNAUTHENTICATED, UNKNOWN }

    private final int authStatus;
    private final String authBody;
    private final int unauthStatus;
    private final String unauthBody;

    /**
     * Bodies are compared on at most this many characters. The oracle is cached between checks, so this bounds what
     * it keeps in memory on applications with very large responses, and keeps each comparison cheap.
     */
    static final int MAX_BODY = 64 * 1024;

    public AuthOracle(int authStatus, String authBody, int unauthStatus, String unauthBody) {
        this.authStatus = authStatus;
        this.authBody = cap(authBody);
        this.unauthStatus = unauthStatus;
        this.unauthBody = cap(unauthBody);
    }

    /** {@code null}-safe truncation to {@link #MAX_BODY} (substring copies, so the oracle never pins the larger string). */
    static String cap(String body) {
        if (body == null) return "";
        return body.length() <= MAX_BODY ? body : body.substring(0, MAX_BODY);
    }

    /** Total length of both stored references (for tests of the memory bound). */
    int storedLength() { return authBody.length() + unauthBody.length(); }

    /**
     * True when the authenticated and unauthenticated references are distinguishable, so the oracle can decide later
     * responses. If they are not (same status and near-identical body), the probe is useless for lifecycle testing
     * and the caller must say so rather than guess.
     */
    public boolean calibrated() {
        if (authStatus != unauthStatus) return classify(authStatus, authBody) == Auth.AUTHENTICATED
                && classify(unauthStatus, unauthBody) == Auth.UNAUTHENTICATED;
        return Similarity.score(authBody, unauthBody) < 0.95
                && classify(authStatus, authBody) == Auth.AUTHENTICATED
                && classify(unauthStatus, unauthBody) == Auth.UNAUTHENTICATED;
    }

    /** Classify one response (status + body) against the calibrated references. */
    public Auth classify(int status, String body) {
        String b = cap(body);
        double da = Similarity.score(b, authBody);
        double du = Similarity.score(b, unauthBody);
        boolean statusAuth = status == authStatus;
        boolean statusUnauth = status == unauthStatus;

        // When the two references have different status codes, the status is a strong signal.
        if (authStatus != unauthStatus) {
            if (statusUnauth && !statusAuth) return du >= MATCH ? Auth.UNAUTHENTICATED : (da >= MATCH ? Auth.AUTHENTICATED : Auth.UNAUTHENTICATED);
            if (statusAuth && !statusUnauth) return da >= MATCH ? Auth.AUTHENTICATED : (du >= MATCH ? Auth.UNAUTHENTICATED : Auth.UNKNOWN);
        }
        // Status does not decide it (same status, or matches neither): fall back to body similarity.
        if (da >= MATCH && da - du > MARGIN) return Auth.AUTHENTICATED;
        if (du >= MATCH && du - da > MARGIN) return Auth.UNAUTHENTICATED;
        if (da - du > MARGIN) return Auth.AUTHENTICATED;
        if (du - da > MARGIN) return Auth.UNAUTHENTICATED;
        return Auth.UNKNOWN;
    }

    public boolean isAuthenticated(int status, String body) {
        return classify(status, body) == Auth.AUTHENTICATED;
    }
}
