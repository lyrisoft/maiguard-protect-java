package com.maiguard.protect;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.security.*;
import java.security.interfaces.EdECPrivateKey;
import java.time.*;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Reuse one thread-safe client per signed application source. */
public final class ProtectClient {
    public enum Action { ALLOW, CHALLENGE, REAUTHENTICATE, RATE_LIMIT, RESTRICT_SESSION, RESTRICT_DEVICE }
    public enum Kind { LOGIN, REGISTRATION, OTP, RECOVERY, CONTENT, SESSION }
    public enum Outcome { REQUEST, FAILED, SUCCEEDED, RATE_EXCEEDED, SESSION_MISMATCH }
    public enum Reason { LOGIN, LOGOUT, ACCOUNT_CHANGE }
    public enum Environment { TEST, LIVE }
    public enum Status { LOW_RISK, INSUFFICIENT, CORROBORATED }

    /** Assessments require a sessionId, verified deviceRef or stable networkKey. Only the Protect SDK session ID may come from a client. */
    public record Context(UUID contextId, UUID sessionId, UUID deviceRef, String networkKey,
                          String subjectKey, Signals signals) {
        public Context {
            requireV4(contextId);
            if (sessionId != null) requireV4(sessionId);
            if (deviceRef != null) requireV4(deviceRef);
            for (String key : new String[]{networkKey, subjectKey}) {
                if (key != null && !key.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid digest");
            }
        }

        public static Context backend(UUID contextId, String networkKey) {
            if (networkKey == null) throw new IllegalArgumentException("Missing network key");
            return new Context(contextId, null, null, networkKey, null, null);
        }

        /** Parse exactly one unmodified X-MaiGuard-Protect-Session value. */
        public static Context linked(UUID contextId, String sessionId) {
            return new Context(contextId, parseV4(sessionId), null, null, null, null);
        }

        @Override public String toString() { return "Protect context"; }
    }

    /** Send only the domain from a validated address. Null flags mean unknown. */
    public record Signals(String emailDomain, Boolean disposableEmail, Boolean nameRisk,
                          Boolean newDevice, Boolean newCountry) {
        public Signals {
            if (emailDomain != null) {
                if (emailDomain.length() > 253) throw new IllegalArgumentException("Invalid domain length");
                String[] labels = emailDomain.split("[.]", -1);
                if (labels.length < 2
                        || !labels[labels.length - 1].matches(".*[a-z].*")
                        || !Arrays.stream(labels).allMatch(label ->
                        label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))) {
                    throw new IllegalArgumentException("Use a lowercase ASCII domain");
                }
            } else if (disposableEmail == null && nameRisk == null && newDevice == null && newCountry == null) {
                throw new IllegalArgumentException("Omit empty signals");
            }
        }

        void write(ObjectNode body, Kind kind) {
            if ((kind != Kind.LOGIN && kind != Kind.REGISTRATION) || (kind == Kind.LOGIN && nameRisk != null)
                    || (kind == Kind.REGISTRATION && (newDevice != null || newCountry != null))) {
                throw new IllegalArgumentException("Signals do not match this flow");
            }
            var signals = body.putObject("signals");
            if (emailDomain != null) signals.put("emailDomain", emailDomain);
            if (disposableEmail != null) signals.put("disposableEmail", disposableEmail);
            if (nameRisk != null) signals.put("nameRisk", nameRisk);
            if (newDevice != null) signals.put("newDevice", newDevice);
            if (newCountry != null) signals.put("newCountry", newCountry);
        }

        @Override public String toString() { return "Protect signals"; }
    }

    /** Apply only action, immediately. Never cache a decision or enforce a recommendation. */
    public record Decision(UUID requestId, Action action, Action recommendation, Status evidence,
                           Instant actionExpiresAt, UUID restrictionId, Instant restrictionExpiresAt) {}

    private static final ObjectMapper JSON = new ObjectMapper(
            JsonFactory.builder().streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(16).build()).build())
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final UUID sourceId;
    private final PrivateKey key;
    private final URI endpoint;
    private final Duration timeout;
    private final Transport transport;
    private final Clock clock;

    public ProtectClient(UUID sourceId, PrivateKey key) {
        this(sourceId, key, URI.create("https://api.maiguard.com"), 1000);
    }

    /** The origin must be trusted server configuration. Each call allows 1 to 10000 milliseconds. */
    public ProtectClient(UUID sourceId, PrivateKey key, URI origin, int timeoutMillis) {
        this(sourceId, key, origin, timeoutMillis, Clock.systemUTC(), null);
    }

    ProtectClient(UUID sourceId, PrivateKey key, URI origin, int timeoutMillis, Clock clock, Transport transport) {
        if (!(key instanceof EdECPrivateKey ed) || !"Ed25519".equals(ed.getParams().getName())) {
            throw new IllegalArgumentException("Use an Ed25519 private key");
        }
        if (!"https".equalsIgnoreCase(origin.getScheme()) || origin.getHost() == null
                || origin.getRawUserInfo() != null || !Set.of("", "/").contains(origin.getRawPath())
                || origin.getRawQuery() != null || origin.getRawFragment() != null
                || origin.getPort() == 0 || origin.getPort() > 65535) {
            throw new IllegalArgumentException("Use an HTTPS origin without credentials, path or query");
        }
        if (timeoutMillis < 1 || timeoutMillis > 10000) throw new IllegalArgumentException("Invalid timeout");
        this.sourceId = Objects.requireNonNull(sourceId);
        this.key = key;
        this.endpoint = origin.resolve("/v1/security/portable/application/" + sourceId);
        this.timeout = Duration.ofMillis(timeoutMillis);
        this.transport = transport == null ? Transport.https(timeout) : transport;
        this.clock = clock;
    }

    /** Use a dedicated random secret distinct from the signing key. */
    public String subjectKey(Environment environment, byte[] secret, String subject) {
        if (environment == null || secret.length < 32 || subject.isBlank() || !UTF_8.newEncoder().canEncode(subject)) {
            throw new IllegalArgumentException("Supply an environment, a 32-byte secret and an account ID");
        }
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            String input = JSON.writeValueAsString(List.of("maiguard-protect-subject-v1", sourceId.toString(),
                    environment.name(), subject));
            return HexFormat.of().formatHex(mac.doFinal(input.getBytes(UTF_8)));
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Cannot derive Protect subject");
        }
    }

    public Decision assess(UUID requestId, Context context, Kind kind, String route, Outcome outcome)
            throws ProtectException {
        validateRoute(route);
        if (context.sessionId() == null && ((context.deviceRef() == null && context.networkKey() == null)
                || context.contextId().equals(context.deviceRef()))) {
            throw new IllegalArgumentException("Backend assessments require a verified deviceRef or a stable networkKey");
        }
        if ((outcome == Outcome.SESSION_MISMATCH && (kind != Kind.SESSION || context.subjectKey() == null))
                || (outcome == Outcome.SUCCEEDED && context.subjectKey() == null
                && Set.of(Kind.LOGIN, Kind.SESSION, Kind.RECOVERY).contains(kind))) {
            throw new IllegalArgumentException("Invalid outcome or missing subject key");
        }
        var body = command("assess", requestId, context)
                .put("kind", kind.name()).put("route", route).put("outcome", outcome.name());
        if (context.deviceRef() != null) body.put("deviceRef", context.deviceRef().toString());
        if (context.subjectKey() != null) body.put("subjectKey", context.subjectKey());
        if (context.networkKey() != null) body.put("networkKey", context.networkKey());
        if (context.signals() != null) context.signals().write(body, kind);
        return decision(send(requestId, body), requestId, kind, outcome, context.deviceRef(), clock.instant());
    }

    /** Pass the exact same context as the assessment. */
    public void report(Context context, Decision decision, Action applied) throws ProtectException {
        if (applied != Action.ALLOW && applied != decision.action()) throw new IllegalArgumentException("Invalid receipt");
        var body = command("report", decision.requestId(), context).put("appliedAction", applied.name());
        if (!send(decision.requestId(), body).path("recorded").booleanValue()) throw invalid();
    }

    /** Close an existing context. Generate a fresh context before the next assessment. */
    public void rotate(UUID requestId, Context context, Reason reason) throws ProtectException {
        var body = command("rotate", requestId, context).put("reason", reason.name());
        if (!send(requestId, body).path("rotated").booleanValue()) throw invalid();
    }

    private static ObjectNode command(String operation, UUID requestId, Context context) {
        requireV4(requestId);
        var body = JSON.createObjectNode().put("version", 1).put("operation", operation)
                .put("requestId", requestId.toString()).put("contextId", context.contextId().toString());
        if (context.sessionId() != null) body.put("sessionId", context.sessionId().toString());
        return body;
    }

    private JsonNode send(UUID requestId, ObjectNode command) throws ProtectException {
        byte[] body = command.toString().getBytes(UTF_8);
        if (body.length > 4096) throw new IllegalArgumentException("Protect request too large");
        String timestamp = Long.toString(clock.millis());
        String signature;
        try {
            var signer = Signature.getInstance("Ed25519");
            signer.initSign(key);
            signer.update(("maiguard-protect-application-v1\n" + sourceId + "\n" + timestamp + "\n").getBytes(UTF_8));
            signer.update(body);
            signature = Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        } catch (GeneralSecurityException | ProviderException e) {
            throw new ProtectException("Cannot sign Protect request");
        }
        var request = HttpRequest.newBuilder(endpoint).timeout(timeout)
                .header("Content-Type", "application/json")
                .header("X-Protect-Timestamp", timestamp).header("X-Protect-Signature", signature)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        byte[] bytes = transport.send(request, body);
        try {
            var data = JSON.readTree(bytes).path("data");
            if (requestId.toString().equals(data.path("requestId").textValue())) return data;
        } catch (IOException e) {
            throw invalid();
        }
        throw invalid();
    }

    private static Decision decision(JsonNode data, UUID id, Kind kind, Outcome outcome, UUID device, Instant now)
            throws ProtectException {
        try {
            var evidence = data.path("evidence");
            var status = Status.valueOf(evidence.path("status").asText(""));
            var action = Action.valueOf(data.path("action").asText(""));
            var recommended = Action.valueOf(data.path("recommendation").asText(""));
            if (!allowed(kind, action) || !allowed(kind, recommended)) throw invalid();
            if (action == Action.ALLOW) {
                if (!data.path("actionExpiresAt").isNull()) throw invalid();
                return new Decision(id, action, recommended, status, null, null, null);
            }
            var expiry = Instant.parse(data.path("actionExpiresAt").asText(""));
            if (status != Status.CORROBORATED || recommended != action || !expiry.isAfter(now)
                    || expiry.isAfter(now.plusSeconds(60))) throw invalid();
            if (evidence.has("policy")) {
                var policy = evidence.path("policy");
                if (!policy.path("version").isInt() || policy.path("version").intValue() != 1
                        || !Set.of("BALANCED", "STRICT", "CUSTOM").contains(policy.path("level").asText(""))
                        || (kind != Kind.LOGIN && kind != Kind.REGISTRATION)
                        || (action == Action.CHALLENGE && outcome == Outcome.SUCCEEDED)
                        || (action == Action.REAUTHENTICATE && outcome != Outcome.SUCCEEDED)) throw invalid();
            }
            UUID restrictionId = null;
            Instant restrictionExpiry = null;
            if (action == Action.RESTRICT_DEVICE) {
                var restriction = data.path("deviceRestriction");
                restrictionId = parseV4(restriction.path("id").asText(""));
                restrictionExpiry = Instant.parse(restriction.path("expiresAt").asText(""));
                if (device == null || restrictionExpiry.isBefore(expiry)) throw invalid();
            }
            return new Decision(id, action, recommended, status, expiry, restrictionId, restrictionExpiry);
        } catch (IllegalArgumentException | DateTimeException e) {
            throw invalid();
        }
    }

    private static boolean allowed(Kind kind, Action action) {
        return switch (action) {
            case ALLOW, RESTRICT_DEVICE -> true;
            case CHALLENGE -> kind == Kind.LOGIN || kind == Kind.REGISTRATION;
            case REAUTHENTICATE -> kind == Kind.LOGIN || kind == Kind.RECOVERY || kind == Kind.SESSION;
            case RATE_LIMIT -> kind == Kind.OTP || kind == Kind.CONTENT || kind == Kind.RECOVERY;
            case RESTRICT_SESSION -> kind == Kind.SESSION;
        };
    }

    static void validateRoute(String route) {
        if (route.equals("/")) return;
        if (route.length() > 200 || !route.startsWith("/")) throw new IllegalArgumentException("Invalid route");
        for (String segment : route.substring(1).split("/", -1)) {
            if (segment.equals(".") || segment.equals("..")
                    || !(segment.matches("[A-Za-z0-9._~-]{1,100}") || segment.matches("[{][A-Za-z_][A-Za-z0-9_]{0,39}[}]"))) {
                throw new IllegalArgumentException("Invalid route segment");
            }
        }
    }

    private static UUID parseV4(String value) {
        if (value == null || value.length() != 36) throw new IllegalArgumentException("Invalid UUID");
        UUID id;
        try {
            id = UUID.fromString(value);
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("Invalid UUID");
        }
        if (!id.toString().equals(value)) throw new IllegalArgumentException("Expected lowercase UUID");
        requireV4(id);
        return id;
    }

    private static void requireV4(UUID id) {
        if (id == null || id.version() != 4 || id.variant() != 2) throw new IllegalArgumentException("Expected UUIDv4");
    }

    private static ProtectException invalid() { return new ProtectException("Invalid Protect response"); }
}
