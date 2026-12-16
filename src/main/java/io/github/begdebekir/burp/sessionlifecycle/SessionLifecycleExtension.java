package io.github.begdebekir.burp.sessionlifecycle;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.awt.Component;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * SessionLifecycle — proves whether sessions and tokens actually stop working when they should.
 *
 * <p>Every check is decided by a <b>probe</b>: a tester-chosen authenticated request whose response differs when the
 * session is valid. The tool first calibrates the probe (authenticated vs stripped) so a status code is never trusted
 * on its own, then mints fresh sessions by replaying the login request — so the tester's own browser session is never
 * killed — and asks, after logout / password change / expiry / reuse, whether the session <i>still</i> authenticates
 * the probe. It works for cookie sessions and for bearer tokens (JWT or opaque) alike; the token format does not
 * matter, only its lifecycle. SessionLifecycle never forges, signs, cracks or edits tokens — that is left to the JWT
 * extensions it deliberately does not duplicate.</p>
 *
 * <p><b>Why the lifecycle checks are a manual tool and not an {@code ActiveScanCheck}.</b> Each check is a multi-step
 * flow built from several requests the tester chooses in the tab — a login request to mint sessions, an
 * authenticated probe, and the logout / password-change / refresh requests — none of which is the single base request
 * a scan check receives. The flows log in repeatedly, log sessions out and change the account's password, which an
 * active scan must never do on its own initiative. They therefore run only from the tab's buttons, after a
 * confirmation dialog that states what will be sent, and their confirmed findings are added to the site map (with any
 * failure logged). What can be decided from traffic Burp has already captured — a session id that is not regenerated,
 * a JWT with a very long lifetime — is a {@link PassiveScanCheck} ({@link Passive}) that never sends a request.</p>
 */
public class SessionLifecycleExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab keeps the short name. */
    static final String NAME = "SessionLifecycle – Session Termination Tester";
    static final String TAB = "SessionLifecycle";
    static final String AUTH_HEADER = "Authorization";
    static final long LONG_LIFETIME_SECONDS = 24L * 3600;
    /** The passive check reads at most this much of a response when looking for a JWT. */
    static final int PASSIVE_SCAN_LIMIT = 64 * 1024;

    private static final String BG_SESSION =
            "A session or token must stop working once the server has a reason to end it — the user logged out, changed "
            + "their password, or the token expired. If it keeps authenticating requests, a stolen or captured credential "
            + "stays usable long after it should, and logout / password change give users a false sense of safety.";

    /**
     * Every setting the checks need, read from the Swing components on the event thread only. Checks run on worker
     * threads and receive this immutable snapshot, so no Swing component is ever read off the EDT.
     */
    record Settings(String target, boolean https, String login, String probe, String logout, String passwordChange,
                    String refresh, String expiredToken, boolean reportIssues) {
        static final Settings DEFAULTS = new Settings("", true, "", "", "", "", "", "", true);

        /** A calibration is only valid for the target, login and probe it was computed with. */
        String calibrationKey() {
            return target.trim() + "\n" + https + "\n" + stripComments(login).trim() + "\n" + stripComments(probe).trim();
        }
    }

    /** Latest snapshot, refreshed on the EDT whenever a setting changes; used by unload and programmatic runs. */
    private volatile Settings current = Settings.DEFAULTS;

    private MontoyaApi api;
    private ExecutorService pool;
    private volatile ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger failures = new AtomicInteger();

    private JTextField target;
    private JCheckBox useHttps;
    private JTextArea loginRequest;
    private JTextArea probeRequest;
    private JTextArea logoutRequest;
    private JTextArea passwordChangeRequest;
    private JTextArea refreshRequest;
    private JTextField expiredToken;
    private JCheckBox reportIssues;
    private volatile JLabel stats;
    private JLabel targetProblem;
    private JLabel problem;

    /** Cached calibration (derived values only, no messages) for the current target/login/probe. */
    private volatile Calibration calib;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "sessionlifecycle", 3);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        try {
            api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        } catch (RuntimeException e) {
            api.logging().logToError(TAB + ": could not register the passive scan check (Burp scanner checks need Burp "
                    + "Suite Professional; the lifecycle checks in the tab still work): " + e, e);
        }
        api.extension().registerUnloadingHandler(() -> {
            savePrefs(current);
            ResultsTable t = table;
            if (t != null) t.saveNow();
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded — open the " + TAB + " tab, set a login request and an "
                + "authenticated probe request, then Calibrate and run the lifecycle checks.");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        target = new JTextField(Ui.pref(api, "sl.target", ""), 28);
        target.setToolTipText("Target host[:port] the requests below are sent to, e.g. app.example.com or 127.0.0.1:8080");
        useHttps = new JCheckBox("HTTPS", Ui.prefBool(api, "sl.https", true));

        loginRequest = Ui.area(7, Ui.pref(api, "sl.login",
                "# Login request. SessionLifecycle replays it to mint FRESH sessions, so your own session is never killed.\n"
                        + "# Paste a raw request (right-click a request → SessionLifecycle: use as login request).\n"), mono);
        probeRequest = Ui.area(7, Ui.pref(api, "sl.probe",
                "# Probe request: an AUTHENTICATED request whose response clearly differs when the session is valid\n"
                        + "# (e.g. GET /api/me). This is the oracle for every check — calibrate it first.\n"), mono);
        logoutRequest = Ui.area(5, Ui.pref(api, "sl.logout",
                "# Optional: logout request (for the logout-invalidation check).\n"), mono);
        passwordChangeRequest = Ui.area(5, Ui.pref(api, "sl.pw",
                "# Optional: password-change request (for the password-change-invalidation check).\n"), mono);
        refreshRequest = Ui.area(5, Ui.pref(api, "sl.refresh",
                "# Optional: OAuth refresh request carrying \"refresh_token\" (for the rotation / reuse check).\n"), mono);
        expiredToken = new JTextField(Ui.pref(api, "sl.expired", ""), 40);
        expiredToken.setToolTipText("Optional: an already-expired JWT to test. Leave blank to use the JWT in the probe's Authorization header.");
        reportIssues = new JCheckBox("Report confirmed findings as Burp issues", Ui.prefBool(api, "sl.issues", true));
        stats = new JLabel("Run: 0 | Findings: 0 | Errors: 0");
        targetProblem = errorLabel();
        problem = errorLabel();

        Runnable refresh = () -> { current = settings(); showProblems(); };
        DocumentListener dl = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { refresh.run(); }
            @Override public void removeUpdate(DocumentEvent e) { refresh.run(); }
            @Override public void changedUpdate(DocumentEvent e) { refresh.run(); }
        };
        for (javax.swing.text.JTextComponent c : new javax.swing.text.JTextComponent[]{target, loginRequest, probeRequest,
                logoutRequest, passwordChangeRequest, refreshRequest, expiredToken})
            c.getDocument().addDocumentListener(dl);
        useHttps.addItemListener(e -> refresh.run());
        reportIssues.addItemListener(e -> refresh.run());
        current = settings();
        showProblems();

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton calibrate = Ui.button("Calibrate probe", e -> confirm("Calibrate probe",
                "Logs in once and sends the probe twice (with the fresh session and with it stripped) to check the probe can tell "
                        + "authenticated from unauthenticated.", this::calibrate));
        JButton bLogout = Ui.button("Check logout", e -> confirm("Logout invalidation",
                "Mints a fresh session, sends your logout request with it, then re-sends the probe to see if the session still works.",
                this::checkLogout));
        JButton bPw = Ui.button("Check password change", e -> confirm("Password-change invalidation",
                "Mints two fresh sessions, changes the password using one, then checks whether the OTHER (pre-change) session still works.",
                this::checkPasswordChange));
        JButton bFix = Ui.button("Check session fixation", e -> confirm("Session fixation",
                "Logs in while presenting a session id chosen before login, then checks whether that pre-login id is valid afterwards.",
                this::checkFixation));
        JButton bRefresh = Ui.button("Check refresh rotation", e -> confirm("Refresh rotation / reuse",
                "Replays your refresh request: refresh with R, refresh with R again, then checks whether the rotated token is revoked.",
                this::checkRefresh));
        JButton bConc = Ui.button("Check concurrent sessions", e -> confirm("Concurrent sessions",
                "Mints two fresh sessions and checks whether both are valid at the same time.", this::checkConcurrent));
        JButton bExp = Ui.button("Check expired token", e -> confirm("Expired token accepted",
                "Sends the probe carrying an expired JWT to see whether the server still accepts it.", this::checkExpiredToken));
        JButton bAll = Ui.button("Run all checks", e -> confirm("Run all checks",
                "Runs every applicable check above in order. State-changing requests (logout, password change) will be sent with "
                        + "sessions the tool minted itself.", this::runAll));

        JPanel reqGrid = new JPanel(new GridLayout(1, 2, 8, 0));
        reqGrid.add(Ui.titled("Login request (mints fresh sessions)", Ui.scroll(loginRequest)));
        reqGrid.add(Ui.titled("Probe request (authenticated oracle)", Ui.scroll(probeRequest)));
        JPanel optGrid = new JPanel(new GridLayout(1, 3, 8, 0));
        optGrid.add(Ui.titled("Logout request", Ui.scroll(logoutRequest)));
        optGrid.add(Ui.titled("Password-change request", Ui.scroll(passwordChangeRequest)));
        optGrid.add(Ui.titled("Refresh request", Ui.scroll(refreshRequest)));

        JPanel controls = Ui.stack(
                Ui.row(new JLabel("Target: "), target, useHttps, save, calibrate, targetProblem),
                reqGrid,
                optGrid,
                Ui.field("Expired JWT to test (optional): ", expiredToken),
                problem,
                Ui.row(bLogout, bPw, bFix, bRefresh, bConc, bExp),
                Ui.row(bAll, reportIssues, stats));

        ResultsTable t = new ResultsTable(api,
                new String[]{"#", "Check", "Carrier", "Result", "Severity", "Detail"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class});
        t.persistIn("table");
        t.setReportTitle(TAB + " — session & token lifecycle");
        t.setColumnWidths(40, 180, 110, 150, 70, 520);
        table = t;

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header(TAB + " — do sessions and tokens stop working when they should?",
                "Proves logout, password-change and expiry invalidation, session fixation and refresh-token rotation by replaying a "
                        + "calibrated probe. The tool logs in by itself to mint fresh sessions, so your own session is never affected."),
                BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(t, BorderLayout.CENTER);
        return root;
    }

    private static JLabel errorLabel() {
        JLabel l = Ui.plainLabel(" ");
        l.setForeground(new Color(0xC0, 0x30, 0x30));
        return l;
    }

    /** Reads every setting from the Swing components. Must be called on the EDT. */
    private Settings settings() {
        return new Settings(target.getText(), useHttps.isSelected(), loginRequest.getText(), probeRequest.getText(),
                logoutRequest.getText(), passwordChangeRequest.getText(), refreshRequest.getText(), expiredToken.getText(),
                reportIssues.isSelected());
    }

    /** Shows invalid settings next to the fields. Must be called on the EDT. */
    private void showProblems() {
        Settings s = current;
        String tp = Validation.target(s.target());
        targetProblem.setText(tp == null ? " " : tp);
        List<String> rest = new ArrayList<>(Validation.all(s, nowSeconds()));
        if (tp != null) rest.remove(tp);
        problem.setText(rest.isEmpty() ? " " : String.join("  |  ", rest));
    }

    /** Captures the settings on the EDT, asks for confirmation, then runs the check on the worker pool. */
    private void confirm(String title, String what, Consumer<Settings> action) {
        Settings s = settings();
        current = s;
        showProblems();
        int r = JOptionPane.showConfirmDialog(Ui.frame(api),
                what + "\n\nSend these requests now?", TAB + " — " + title, JOptionPane.YES_NO_OPTION);
        if (r == JOptionPane.YES_OPTION) Workers.run(api, pool, () -> action.accept(s));
    }

    /** Save button / context menu: validate, show problems and persist. Must be called on the EDT. */
    private void saveSettings() {
        Settings s = settings();
        current = s;
        showProblems();
        savePrefs(s);
    }

    /** Persists a snapshot; touches no Swing component, so it is safe from the unload thread. */
    private void savePrefs(Settings s) {
        try {
            Ui.savePref(api, "sl.target", s.target());
            Ui.savePrefBool(api, "sl.https", s.https());
            Ui.savePref(api, "sl.login", s.login());
            Ui.savePref(api, "sl.probe", s.probe());
            Ui.savePref(api, "sl.logout", s.logout());
            Ui.savePref(api, "sl.pw", s.passwordChange());
            Ui.savePref(api, "sl.refresh", s.refresh());
            Ui.savePref(api, "sl.expired", s.expiredToken());
            Ui.savePrefBool(api, "sl.issues", s.reportIssues());
        } catch (RuntimeException e) {
            api.logging().logToError(TAB + ": could not save the settings: " + e, e);
        }
    }

    private static long nowSeconds() { return System.currentTimeMillis() / 1000L; }

    // ------------------------------------------------------------------ request building / sending

    static HttpService service(Settings s) {
        String t = s.target().trim();
        boolean secure = s.https();
        String host = t;
        int port = secure ? 443 : 80;
        int colon = t.lastIndexOf(':');
        boolean ipv6NoPort = t.startsWith("[") && t.endsWith("]");
        if (!ipv6NoPort && colon > 0 && colon < t.length() - 1) {
            try {
                port = Integer.parseInt(t.substring(colon + 1).trim());
                host = t.substring(0, colon).trim();
            } catch (NumberFormatException ignored) {
                // Parsing fallback: Validation.target reports the bad port next to the field and in the results.
                host = t;
            }
        }
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        return HttpService.httpService(host, port, secure);
    }

    /** Build a request from raw text (one of the text areas), normalising line endings and Content-Length. */
    private static HttpRequest build(Settings s, String rawText) {
        String raw = stripComments(rawText).replace("\r\n", "\n").replace("\n", "\r\n");
        if (!raw.endsWith("\r\n\r\n")) raw = raw.endsWith("\r\n") ? raw + "\r\n" : raw + "\r\n\r\n";
        HttpRequest r = HttpRequest.httpRequest(service(s), raw);
        return r.withBody(r.body());
    }

    /** Drop leading # comment / blank lines, keeping the request itself. */
    static String stripComments(String rawText) {
        if (rawText == null) return "";
        String[] lines = rawText.split("\r?\n", -1);
        int start = 0;
        while (start < lines.length) {
            String t = lines[start].trim();
            if (t.isEmpty() || t.startsWith("#")) start++;
            else break;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < lines.length; i++) {
            if (i > start) sb.append('\n');
            sb.append(lines[i]);
        }
        return sb.toString();
    }

    private HttpRequestResponse send(HttpRequest req) {
        return Net.send(api, req);
    }

    private static int status(HttpRequestResponse rr) { return Net.status(rr); }
    private static String body(HttpRequestResponse rr) { return Net.body(rr); }
    private static boolean is2xx(HttpRequestResponse rr) { int s = Net.status(rr); return s >= 200 && s < 300; }

    // ------------------------------------------------------------------ sessions

    /** A minted set of credentials: session cookies plus optional bearer / refresh tokens. Lives for one check only. */
    private static final class Session {
        final LinkedHashMap<String, String> cookies = new LinkedHashMap<>();
        String access;
        String refresh;
        HttpRequestResponse loginRr;

        boolean empty() { return cookies.isEmpty() && access == null; }
    }

    private Session mint(Settings st) {
        return mintFrom(build(st, st.login()));
    }

    private Session mintWith(Settings st, String cookieName, String value) {
        HttpRequest login = build(st, st.login());
        login = Net.setHeader(login, "Cookie", Carriers.setCookie(login.headerValue("Cookie"), cookieName, value));
        return mintFrom(login);
    }

    private Session mintFrom(HttpRequest login) {
        Session s = new Session();
        HttpRequestResponse rr = send(login);
        s.loginRr = rr;
        if (Net.ok(rr)) {
            for (HttpHeader h : rr.response().headers()) {
                if (!h.name().equalsIgnoreCase("Set-Cookie")) continue;
                Carriers.SetCookie sc = Carriers.parseSetCookie(h.value());
                if (sc != null && !sc.cleared) s.cookies.put(sc.name, sc.value);
            }
            String b = body(rr);
            s.access = Carriers.extractToken(b, "access_token");
            if (s.access == null) s.access = Carriers.extractToken(b, "token");
            s.refresh = Carriers.extractToken(b, "refresh_token");
        } else {
            failure("login", login.method() + " " + login.url(), "no response to the login request");
        }
        return s;
    }

    private static String bearerScheme(HttpRequest probe) {
        String a = probe.headerValue(AUTH_HEADER);
        if (a != null) {
            int sp = a.indexOf(' ');
            if (sp > 0) return a.substring(0, sp + 1);
        }
        return "Bearer ";
    }

    /** Apply a minted session's carriers (cookies + bearer) to a request. */
    private static HttpRequest applyTo(HttpRequest req, Session s) {
        HttpRequest r = req;
        if (!s.cookies.isEmpty()) {
            Map<String, String> cm = Carriers.parseCookieHeader(r.headerValue("Cookie"));
            cm.putAll(s.cookies);
            r = Net.setHeader(r, "Cookie", Carriers.buildCookieHeader(cm));
        }
        if (s.access != null) {
            r = Net.setHeader(r, AUTH_HEADER, bearerScheme(req) + s.access);
        }
        return r;
    }

    /** Remove a session's carriers to build the unauthenticated variant. */
    private static HttpRequest stripSession(HttpRequest req, Session s) {
        HttpRequest r = req;
        if (!s.cookies.isEmpty()) {
            Map<String, String> cm = Carriers.parseCookieHeader(r.headerValue("Cookie"));
            for (String name : s.cookies.keySet()) cm.remove(name);
            r = cm.isEmpty() ? Net.removeHeaderAll(r, "Cookie") : Net.setHeader(r, "Cookie", Carriers.buildCookieHeader(cm));
        }
        r = Net.removeHeaderAll(r, AUTH_HEADER);
        return r;
    }

    // ------------------------------------------------------------------ calibration

    /**
     * The derived result of calibrating the probe. It keeps no {@link HttpRequestResponse}: the calibration evidence
     * goes to the results table (temp-file backed) and only this small record is cached between checks.
     */
    record Calibration(boolean ok, String message, AuthOracle oracle, boolean bearer, String cookieName, String key,
                       int authStatus, int unauthStatus) {
        static Calibration fail(String key, String msg) { return new Calibration(false, msg, null, false, null, key, 0, 0); }

        String carrier() { return bearer ? "bearer token" : (cookieName != null ? "cookie " + cookieName : "session"); }
    }

    /** Calibration plus the messages that prove it, handed to the results table once and then dropped. */
    private record Calibrated(Calibration c, LinkedHashMap<String, HttpRequestResponse> evidence) {}

    /** Programmatic entry point (uses the latest settings snapshot). */
    void calibrate() { guarded("Calibration", current, this::calibrate); }

    /** Button action: (re)compute and report the calibration. */
    void calibrate(Settings s) {
        Calibrated cd = computeCalibration(s);
        Calibration c = cd.c();
        calib = c;
        if (c.ok()) {
            addRow("Calibration", c.carrier(), "CALIBRATED", "Info",
                    "Probe tells authenticated (" + c.authStatus() + ") from unauthenticated (" + c.unauthStatus()
                            + "). Carrier: " + c.carrier() + ".", ResultsTable.GREEN, cd.evidence(), false);
        } else {
            addRow("Calibration", "—", "NOT CALIBRATED", "Info", c.message(), ResultsTable.YELLOW, cd.evidence(), false);
        }
    }

    /** Reuses the cached calibration only if it was computed for the same target, login and probe. */
    private Calibration ensureCalibrated(Settings s) {
        Calibration c = calib;
        if (c == null || !c.key().equals(s.calibrationKey())) {
            c = computeCalibration(s).c();
            calib = c;
        }
        return c;
    }

    private Calibrated computeCalibration(Settings st) {
        String key = st.calibrationKey();
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        String bad = firstNonNull(Validation.target(st.target()), Validation.request("Login", st.login(), true),
                Validation.request("Probe", st.probe(), true));
        if (bad != null) return new Calibrated(Calibration.fail(key, "settings: " + bad), m);
        Session s;
        try {
            s = mint(st);
        } catch (RuntimeException e) {
            failure("login", st.target(), "could not build / send the login request: " + e);
            return new Calibrated(Calibration.fail(key, "could not build / send the login request: " + e.getMessage()), m);
        }
        if (s.loginRr != null) m.put("Login (mint)", s.loginRr);
        if (s.empty())
            return new Calibrated(Calibration.fail(key, Net.ok(s.loginRr)
                    ? "the login request returned no session cookie and no token — check the login request and target"
                    : "the login request got no response — check the target and the HTTPS box"), m);
        HttpRequest probe;
        try {
            probe = build(st, st.probe());
        } catch (RuntimeException e) {
            failure("probe", st.target(), "could not build the probe request: " + e);
            return new Calibrated(Calibration.fail(key, "could not build the probe request: " + e.getMessage()), m);
        }
        HttpRequestResponse authed = send(applyTo(probe, s));
        HttpRequestResponse unauth = send(stripSession(probe, s));
        if (authed != null) m.put("Probe — authenticated", authed);
        if (unauth != null) m.put("Probe — stripped", unauth);
        if (!Net.ok(authed) || !Net.ok(unauth)) {
            failure("calibration", probe.url(), "the probe request did not return a response");
            return new Calibrated(Calibration.fail(key, "the probe request did not return a response (check the target and the request)"), m);
        }
        AuthOracle oracle = new AuthOracle(status(authed), body(authed), status(unauth), body(unauth));
        if (!oracle.calibrated())
            return new Calibrated(Calibration.fail(key, "the probe returns the same thing with and without the session, so it "
                    + "cannot be used as an oracle — choose a probe whose response clearly changes when authenticated"), m);
        boolean bearer = s.access != null && s.cookies.isEmpty();
        String cookieName = detectCookieCarrier(probe, s, oracle);
        return new Calibrated(new Calibration(true, "", oracle, bearer, cookieName, key, status(authed), status(unauth)), m);
    }

    private static String firstNonNull(String... xs) {
        for (String x : xs) if (x != null) return x;
        return null;
    }

    private String detectCookieCarrier(HttpRequest probe, Session s, AuthOracle oracle) {
        if (s.cookies.isEmpty()) return null;
        String fallback = null;
        for (String name : s.cookies.keySet()) {
            if (fallback == null && Carriers.sessionLooking(name)) fallback = name;
            HttpRequest r = applyTo(probe, s);
            Map<String, String> cm = Carriers.parseCookieHeader(r.headerValue("Cookie"));
            cm.remove(name);
            r = cm.isEmpty() ? Net.removeHeaderAll(r, "Cookie") : Net.setHeader(r, "Cookie", Carriers.buildCookieHeader(cm));
            HttpRequestResponse rr = send(r);
            if (Net.ok(rr) && oracle.classify(status(rr), body(rr)) == AuthOracle.Auth.UNAUTHENTICATED) return name;
        }
        return fallback != null ? fallback : s.cookies.keySet().iterator().next();
    }

    private static boolean authed(Calibration c, HttpRequestResponse rr) {
        return Net.ok(rr) && c.oracle().isAuthenticated(status(rr), body(rr));
    }

    /**
     * A verdict needs a response. When a decisive request got none, the check is reported UNVERIFIABLE (and counted
     * as an error) instead of being read as "session rejected", which would hide a real finding.
     */
    private boolean answered(String check, String phase, HttpRequestResponse rr, HttpRequest sent) {
        if (Net.ok(rr)) return true;
        String where = sent == null ? "" : sent.method() + " " + sent.url();
        failure(check + " / " + phase, where, "no response");
        unverifiable(check, "the " + phase + " request got no response (" + where + "), so no verdict was reached");
        return false;
    }

    // ------------------------------------------------------------------ checks

    /** Runs one check and turns any unexpected error into a logged, counted, visible ERROR row. */
    private void guarded(String check, Settings s, Consumer<Settings> body) {
        try {
            body.accept(s);
        } catch (RuntimeException e) {
            failures.incrementAndGet();
            api.logging().logToError(TAB + ": " + check + " failed (target " + s.target() + "): " + e, e);
            addRow(check, "—", "ERROR", "Info", "The check stopped with an error: " + e.getMessage()
                    + " (details in the extension's error output).", ResultsTable.YELLOW, null, false);
        }
    }

    void checkLogout() { guarded("Logout invalidation", current, this::checkLogout); }

    void checkLogout(Settings st) {
        String check = "Logout invalidation";
        Calibration c = ensureCalibrated(st);
        if (!c.ok()) { unverifiable(check, c.message()); return; }
        if (Text.isBlank(stripComments(st.logout()))) { unverifiable(check, "no logout request configured"); return; }
        String bad = Validation.request("Logout", st.logout(), false);
        if (bad != null) { unverifiable(check, "skipped — " + bad); return; }
        Session s = mint(st);
        HttpRequest probe = applyTo(build(st, st.probe()), s);
        HttpRequestResponse before = send(probe);
        if (!authed(c, before)) { unverifiable(check, "could not mint a working session to test with"); return; }
        HttpRequest logout = applyTo(build(st, st.logout()), s);
        HttpRequestResponse logoutRr = send(logout);
        if (!answered(check, "logout", logoutRr, logout)) return;
        HttpRequestResponse after = send(probe);
        if (!answered(check, "probe after logout", after, probe)) return;
        boolean still = authed(c, after);
        LinkedHashMap<String, HttpRequestResponse> m = evidence(s.loginRr, before, logoutRr, after,
                "Login (mint)", "Probe before logout", "Logout", "Probe after logout");
        if (still) {
            String sev = c.bearer() ? "High" : "Medium";
            finding(check, c.carrier(), "STILL VALID", sev,
                    "The session still authenticated the probe after the logout request was sent"
                            + (c.bearer() ? " (long-lived bearer token — logout did nothing server-side)." : "."), m);
            reportIssue(st, "Session not invalidated on logout",
                    "After the logout request was sent with a freshly minted session, the same session still authenticated the "
                            + "probe request <b>" + Text.html(probeLine(st)) + "</b>. The server treats logout as a client-side action "
                            + "only" + (c.bearer() ? ", which is especially dangerous for a stateless bearer token that cannot be recalled." : ".")
                            + " SessionLifecycle confirmed this by re-sending the probe with the logged-out session; the evidence is attached.",
                    "Invalidate the session on the server when the user logs out: delete the server-side session, and for stateless "
                            + "tokens keep a short expiry and a server-side revocation (deny) list that logout adds to.",
                    c.bearer() ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM, after, before, logoutRr);
        } else {
            ok(check, c.carrier(), "The session was rejected after logout.", m);
        }
    }

    void checkPasswordChange() { guarded("Password-change invalidation", current, this::checkPasswordChange); }

    void checkPasswordChange(Settings st) {
        String check = "Password-change invalidation";
        Calibration c = ensureCalibrated(st);
        if (!c.ok()) { unverifiable(check, c.message()); return; }
        if (Text.isBlank(stripComments(st.passwordChange()))) { unverifiable(check, "no password-change request configured"); return; }
        String bad = Validation.request("Password-change", st.passwordChange(), false);
        if (bad != null) { unverifiable(check, "skipped — " + bad); return; }
        Session victim = mint(st);
        Session actor = mint(st);
        HttpRequest victimProbe = applyTo(build(st, st.probe()), victim);
        HttpRequestResponse before = send(victimProbe);
        if (!authed(c, before)) { unverifiable(check, "could not mint a working session to test with"); return; }
        HttpRequest pw = applyTo(build(st, st.passwordChange()), actor);
        HttpRequestResponse pwRr = send(pw);
        if (!answered(check, "password-change", pwRr, pw)) return;
        HttpRequestResponse after = send(victimProbe);
        if (!answered(check, "probe after the password change", after, victimProbe)) return;
        boolean still = authed(c, after);
        LinkedHashMap<String, HttpRequestResponse> m = evidence(victim.loginRr, before, pwRr, after,
                "Victim login (mint)", "Victim probe before", "Password change (other session)", "Victim probe after");
        if (still) {
            finding(check, c.carrier(), "STILL VALID", "High",
                    "A session issued before the password change still authenticated the probe after the password was changed "
                            + "from a different session.", m);
            reportIssue(st, "Sessions not invalidated on password change",
                    "After the password was changed using one session, another session of the same user that was issued <b>before</b> the "
                            + "change still authenticated the probe <b>" + Text.html(probeLine(st)) + "</b>. A user who changes their password "
                            + "(often because it may be compromised) expects every other session to be logged out; here they are not.",
                    "On a password change, invalidate all of the user's other sessions server-side (and revoke tokens issued before the "
                            + "change), keeping only the session that performed the change.",
                    AuditIssueSeverity.HIGH, after, before, pwRr);
        } else {
            ok(check, c.carrier(), "The pre-change session was rejected after the password change.", m);
        }
    }

    void checkFixation() { guarded("Session fixation", current, this::checkFixation); }

    void checkFixation(Settings st) {
        String check = "Session fixation";
        Calibration c = ensureCalibrated(st);
        if (!c.ok()) { unverifiable(check, c.message()); return; }
        if (c.bearer() || c.cookieName() == null) {
            unverifiable(check, "applies to cookie-based sessions; this probe uses "
                    + (c.bearer() ? "a bearer token" : "a session carrier the tool could not identify"));
            return;
        }
        String name = c.cookieName();
        String fixed = "slfix" + Text.rand(14);
        Session s = mintWith(st, name, fixed);
        if (!Net.ok(s.loginRr)) { // already logged and counted by mintFrom
            unverifiable(check, "the login presenting the pre-set id got no response, so no verdict was reached");
            return;
        }
        String issued = s.cookies.get(name);
        boolean idUnchanged = issued == null || issued.equals(fixed);
        HttpRequest probe = build(st, st.probe());
        Map<String, String> cm = Carriers.parseCookieHeader(probe.headerValue("Cookie"));
        cm.put(name, fixed);
        HttpRequest fixedProbe = Net.removeHeaderAll(Net.setHeader(probe, "Cookie", Carriers.buildCookieHeader(cm)), AUTH_HEADER);
        HttpRequestResponse rr = send(fixedProbe);
        if (!answered(check, "probe with the pre-login id", rr, fixedProbe)) return;
        boolean validAfter = authed(c, rr);
        String carrier = "cookie " + name;
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        m.put("Login presenting a pre-set " + name, s.loginRr);
        m.put("Probe with the pre-login " + name, rr);
        if (validAfter) {
            finding(check, carrier, "FIXATED", "High",
                    "A " + name + " value chosen before login was valid as an authenticated session after login"
                            + (idUnchanged ? " and login did not issue a new session id." : "."), m);
            reportIssue(st, "Session fixation (session id not renewed at login)",
                    "A session identifier (<b>" + Text.html(name) + "</b>) that was set <b>before</b> authentication remained valid "
                            + "as an authenticated session after login. An attacker who plants a known session id in a victim's browser can "
                            + "ride the victim's session once they log in."
                            + (idUnchanged ? " The login response did not issue a fresh session id." : ""),
                    "Always issue a brand-new session identifier at login and invalidate any identifier presented before authentication.",
                    AuditIssueSeverity.HIGH, rr, s.loginRr);
        } else {
            ok(check, carrier, "The pre-login session id was not valid after login (a new id was issued).", m);
        }
    }

    void checkRefresh() { guarded("Refresh rotation / reuse", current, this::checkRefresh); }

    void checkRefresh(Settings st) {
        String check = "Refresh rotation / reuse";
        Calibration c = ensureCalibrated(st);
        if (!c.ok()) { unverifiable(check, c.message()); return; }
        if (Text.isBlank(stripComments(st.refresh()))) { info(check, "—", "no refresh request configured — skipped", null); return; }
        String bad = Validation.refresh(st.refresh());
        if (bad != null) { unverifiable(check, "skipped — " + bad); return; }
        Session s = mint(st);
        if (s.refresh == null) { unverifiable(check, "no refresh_token found in the login response"); return; }
        HttpRequestResponse rr1 = sendRefresh(st, s.refresh);
        if (!answered(check, "first refresh", rr1, rr1 == null ? null : rr1.request())) return;
        String r2 = Carriers.extractToken(body(rr1), "refresh_token");
        if (!is2xx(rr1) || r2 == null) { unverifiable(check, "the first refresh did not succeed or returned no new refresh_token"); return; }
        HttpRequestResponse rr2 = sendRefresh(st, s.refresh); // reuse the original R
        if (!answered(check, "refresh reusing the original token", rr2, rr2 == null ? null : rr2.request())) return;
        boolean reuseAccepted = is2xx(rr2) && Carriers.extractToken(body(rr2), "refresh_token") != null;
        HttpRequestResponse rr3 = sendRefresh(st, r2); // is the rotated-to token still usable after the reuse?
        if (!answered(check, "refresh with the rotated token", rr3, rr3 == null ? null : rr3.request())) return;
        boolean r2Valid = is2xx(rr3) && Carriers.extractToken(body(rr3), "refresh_token") != null;
        List<Refresh.Finding> fs = Refresh.classify(reuseAccepted, r2Valid);
        LinkedHashMap<String, HttpRequestResponse> m = evidence(s.loginRr, rr1, rr2, rr3,
                "Login (mint)", "Refresh #1 (R → R2)", "Refresh #2 (reuse R)", "Refresh R2 after reuse");
        if (fs.isEmpty()) {
            ok(check, "refresh token", "Refresh tokens are rotated (single-use) and reuse is detected.", m);
        } else {
            for (Refresh.Finding f : fs) {
                String detail = f == Refresh.Finding.NO_ROTATION
                        ? "The same refresh token was accepted a second time, so refresh tokens are not rotated — a captured refresh "
                            + "token stays usable indefinitely."
                        : "Refresh tokens are rotated, but reusing an old one did not revoke the family: the token it had been rotated to "
                            + "still worked, so refresh-token theft cannot be detected (OAuth 2.0 Security BCP).";
                finding(check, "refresh token", f == Refresh.Finding.NO_ROTATION ? "NO ROTATION" : "NO REUSE DETECTION",
                        "Medium", detail, m);
                reportIssue(st, f.label, detail
                        + "<br><br>SessionLifecycle replayed the refresh request three times (refresh with R, refresh with R again, then the "
                        + "rotated token) to confirm this; the evidence is attached.",
                        "Rotate refresh tokens on every use (make each single-use) and, when an already-used refresh token is presented, "
                            + "revoke the entire token family so stolen tokens are detected and cut off.",
                        AuditIssueSeverity.MEDIUM, rr2, rr1, rr3);
            }
        }
    }

    private HttpRequestResponse sendRefresh(Settings st, String token) {
        HttpRequest r = build(st, st.refresh());
        String nb = Carriers.setToken(r.bodyToString(), "refresh_token", token);
        if (nb != null && !nb.equals(r.bodyToString())) r = r.withBody(nb);
        return send(r);
    }

    void checkConcurrent() { guarded("Concurrent sessions", current, this::checkConcurrent); }

    void checkConcurrent(Settings st) {
        String check = "Concurrent sessions";
        Calibration c = ensureCalibrated(st);
        if (!c.ok()) { unverifiable(check, c.message()); return; }
        Session s1 = mint(st);
        Session s2 = mint(st);
        HttpRequest q1 = applyTo(build(st, st.probe()), s1);
        HttpRequest q2 = applyTo(build(st, st.probe()), s2);
        HttpRequestResponse p1 = send(q1);
        if (!answered(check, "session 1 probe", p1, q1)) return;
        HttpRequestResponse p2 = send(q2);
        if (!answered(check, "session 2 probe", p2, q2)) return;
        int n = (authed(c, p1) ? 1 : 0) + (authed(c, p2) ? 1 : 0);
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        m.put("Session 1 probe", p1);
        m.put("Session 2 probe", p2);
        String detail = n >= 2
                ? "Two independent logins are both valid at the same time (concurrent sessions allowed, count = " + n + "). This is "
                    + "informational — report it only if the application's policy forbids concurrent sessions."
                : "Only " + n + " of the two fresh logins remained valid, so the server appears to allow a single session per user.";
        info(check, c.carrier(), detail, m);
    }

    void checkExpiredToken() { guarded("Expired token accepted", current, this::checkExpiredToken); }

    void checkExpiredToken(Settings st) {
        String check = "Expired token accepted";
        Calibration c = ensureCalibrated(st);
        if (!c.ok()) { unverifiable(check, c.message()); return; }
        String raw = st.expiredToken().trim();
        String token = !raw.isEmpty() ? raw : bearerFromProbe(st);
        JwtLite j = token == null ? null : JwtLite.parse(token);
        if (j == null) j = token == null ? null : JwtLite.firstIn(token);
        if (j == null) {
            unverifiable(check, "no JWT available — paste an expired JWT, or use a probe whose Authorization header carries a JWT");
            return;
        }
        long now = nowSeconds();
        if (!j.isExpired(now)) {
            unverifiable(check, "the token's exp is not in the past" + (j.hasExp() ? "" : " (it has no exp claim)")
                    + " — capture or paste a token that has already expired");
            return;
        }
        HttpRequest probe = build(st, st.probe());
        probe = Net.setHeader(probe, AUTH_HEADER, bearerScheme(probe) + j.raw);
        HttpRequestResponse rr = send(probe);
        if (!answered(check, "probe with the expired JWT", rr, probe)) return;
        boolean still = authed(c, rr);
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        m.put("Probe with the expired JWT", rr);
        if (still) {
            finding(check, "bearer token", "ACCEPTED", "High",
                    "A JWT whose exp is in the past (expired " + (now - j.exp()) + "s ago) still authenticated the probe — the server "
                            + "does not enforce token expiry.", m);
            reportIssue(st, "Expired token still accepted",
                    "A JWT whose <code>exp</code> claim is in the past still authenticated the probe <b>" + Text.html(probeLine(st))
                            + "</b>. The server does not validate the token's expiry, so a captured token never stops working.",
                    "Validate the <code>exp</code> claim on every request and reject expired tokens; keep access tokens short-lived.",
                    AuditIssueSeverity.HIGH, rr);
        } else {
            ok(check, "bearer token", "The expired token was rejected (expiry is enforced).", m);
        }
    }

    void runAll() { runAll(current); }

    void runAll(Settings st) {
        guarded("Calibration", st, this::calibrate);
        Calibration c = calib;
        if (c == null || !c.ok()) return;
        guarded("Logout invalidation", st, this::checkLogout);
        guarded("Password-change invalidation", st, this::checkPasswordChange);
        guarded("Session fixation", st, this::checkFixation);
        guarded("Refresh rotation / reuse", st, this::checkRefresh);
        guarded("Concurrent sessions", st, this::checkConcurrent);
        guarded("Expired token accepted", st, this::checkExpiredToken);
    }

    private static String bearerFromProbe(Settings st) {
        HttpRequest probe = build(st, st.probe());
        String a = probe.headerValue(AUTH_HEADER);
        if (a == null) return null;
        int sp = a.indexOf(' ');
        return sp > 0 ? a.substring(sp + 1).trim() : a.trim();
    }

    private static String probeLine(Settings st) {
        HttpRequest probe = build(st, st.probe());
        return probe.method() + " " + probe.url();
    }

    // ------------------------------------------------------------------ results table + issues

    private static LinkedHashMap<String, HttpRequestResponse> evidence(HttpRequestResponse a, HttpRequestResponse b,
            HttpRequestResponse d, HttpRequestResponse e, String la, String lb, String ld, String le) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (a != null) m.put(la, a);
        if (b != null) m.put(lb, b);
        if (d != null) m.put(ld, d);
        if (e != null) m.put(le, e);
        return m;
    }

    private void addRow(String check, String carrier, String result, String severity, String detail,
                        Color color, LinkedHashMap<String, HttpRequestResponse> messages, boolean isFinding) {
        ResultsTable t = table;
        if (t == null) {
            api.logging().logToError(TAB + ": results table not ready; dropped row: " + check + " " + result + " " + detail);
            return;
        }
        t.add(new Object[]{counter.incrementAndGet(), check, carrier, result, severity, detail},
                color, messages == null ? new LinkedHashMap<>() : messages);
        if (isFinding) findings.incrementAndGet();
        refreshStats();
    }

    private void refreshStats() {
        String text = "Run: " + counter.get() + " | Findings: " + findings.get() + " | Errors: " + failures.get();
        Ui.later(() -> {
            JLabel l = stats;
            if (l != null) l.setText(text);
        });
    }

    /** Logs and counts a failure (target / request and phase in the message) so it shows in the tab's status. */
    private void failure(String phase, String where, String what) {
        failures.incrementAndGet();
        api.logging().logToError(TAB + ": " + phase + " failed for " + where + ": " + what);
        refreshStats();
    }

    private void finding(String check, String carrier, String result, String severity, String detail,
                         LinkedHashMap<String, HttpRequestResponse> m) {
        addRow(check, carrier, result, severity, detail, ResultsTable.RED, m, true);
    }

    private void ok(String check, String carrier, String detail, LinkedHashMap<String, HttpRequestResponse> m) {
        addRow(check, carrier, "OK", "Info", detail, ResultsTable.GREEN, m, false);
    }

    private void info(String check, String carrier, String detail, LinkedHashMap<String, HttpRequestResponse> m) {
        addRow(check, carrier, "INFO", "Info", detail, null, m, false);
    }

    private void unverifiable(String check, String why) {
        addRow(check, "—", "UNVERIFIABLE", "Info", why, ResultsTable.YELLOW, null, false);
    }

    private void reportIssue(Settings st, String name, String detailHtml, String remediationHtml, AuditIssueSeverity severity,
                             HttpRequestResponse base, HttpRequestResponse... evidence) {
        if (!st.reportIssues() || base == null) return;
        try {
            // A manual multi-step test is not a scanner task, so its confirmed findings are added to the site map.
            api.siteMap().add(Issues.issue(name + " (" + TAB + ")", detailHtml, remediationHtml, BG_SESSION,
                    base, severity, AuditIssueConfidence.FIRM, evidence));
        } catch (RuntimeException e) {
            api.logging().logToError(TAB + ": could not add the issue \"" + name + "\" for " + base.request().url()
                    + " to the site map (issues need Burp Suite Professional; the result is still in the " + TAB + " table): " + e, e);
        }
    }

    // ------------------------------------------------------------------ passive scan check

    /** First {@code limit} characters of a message: the passive check never regex-scans unbounded bodies. */
    static String head(String s, int limit) {
        if (s == null) return null;
        return s.length() <= limit ? s : s.substring(0, limit);
    }

    /** Analysis of traffic Burp already captured. Never sends a request and reads no settings. */
    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return TAB + " passive"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            List<AuditIssue> issues = new ArrayList<>();
            if (rr == null || rr.request() == null) return AuditResult.auditResult(issues);
            HttpRequest req = rr.request();

            // 1. Session identifier not regenerated: a Set-Cookie echoes a session id the request already carried.
            if (rr.hasResponse()) {
                String reqCookie = req.headerValue("Cookie");
                for (HttpHeader h : rr.response().headers()) {
                    if (!h.name().equalsIgnoreCase("Set-Cookie")) continue;
                    Carriers.SetCookie sc = Carriers.parseSetCookie(h.value());
                    if (sc == null || sc.cleared || !Carriers.sessionLooking(sc.name)) continue;
                    String had = Carriers.cookieValue(reqCookie, sc.name);
                    if (had != null && !had.isEmpty() && had.equals(sc.value)) {
                        issues.add(Issues.issue("Session identifier not regenerated (" + TAB + ")",
                                "The response re-issues the session cookie " + Issues.code(sc.name) + " with the <b>same value</b> the "
                                        + "request already carried, so the session id is not renewed. If this happens across a login, the "
                                        + "application may be vulnerable to session fixation.",
                                "Issue a fresh session identifier whenever the privilege level changes (especially at login).",
                                BG_SESSION, rr, AuditIssueSeverity.LOW, AuditIssueConfidence.TENTATIVE,
                                Issues.markRequest(Issues.markResponse(rr, sc.name + "=" + sc.value), sc.name + "=" + sc.value)));
                    }
                }
            }

            // 2. JWT with a very long declared lifetime (exp - iat) — informational lifecycle note.
            JwtLite j = JwtLite.firstIn(head(req.toString(), PASSIVE_SCAN_LIMIT));
            if (j == null && rr.hasResponse()) j = JwtLite.firstIn(head(rr.response().toString(), PASSIVE_SCAN_LIMIT));
            if (j != null) {
                Long life = j.lifetimeSeconds();
                if (life != null && life > LONG_LIFETIME_SECONDS) {
                    issues.add(Issues.issue("JWT with a long lifetime (" + TAB + ")",
                            "A JWT in this message is valid for " + (life / 3600) + " hours (exp - iat). A long-lived token stays usable "
                                    + "for that whole window if it is stolen, and cannot be recalled unless the server keeps a revocation list.",
                            "Keep access tokens short-lived (minutes to an hour) and use refresh tokens with rotation.",
                            BG_SESSION, rr, AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN, rr));
                }
            }
            return AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    // ------------------------------------------------------------------ context menu

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty() || sel.get(0) == null) return List.of();
            HttpRequestResponse rr = sel.get(0);
            List<Component> items = new ArrayList<>();
            items.add(assign(TAB + ": use as login request", rr, () -> loginRequest));
            items.add(assign(TAB + ": use as probe request", rr, () -> probeRequest));
            items.add(assign(TAB + ": use as logout request", rr, () -> logoutRequest));
            items.add(assign(TAB + ": use as password-change request", rr, () -> passwordChangeRequest));
            items.add(assign(TAB + ": use as refresh request", rr, () -> refreshRequest));
            return items;
        }

        /** The text area is looked up when the item is clicked (on the EDT), never while the menu is being built. */
        private JMenuItem assign(String label, HttpRequestResponse rr, java.util.function.Supplier<JTextArea> area) {
            JMenuItem item = new JMenuItem(label);
            item.addActionListener(e -> {
                HttpService svc = rr.httpService();
                String host = svc == null ? "" : svc.host() + (svc.port() == 80 || svc.port() == 443 ? "" : ":" + svc.port());
                String raw = rr.request().toString();
                Ui.later(() -> {
                    JTextArea a = area.get();
                    if (a == null) return;
                    a.setText(raw);
                    if (!host.isEmpty() && Text.isBlank(target.getText())) {
                        target.setText(host);
                        useHttps.setSelected(svc.secure());
                    }
                    saveSettings();
                });
            });
            return item;
        }
    }
}
