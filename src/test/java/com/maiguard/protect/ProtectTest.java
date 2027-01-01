package com.maiguard.protect;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.*;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.BiConsumer;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;
import static com.maiguard.protect.ProtectClient.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class ProtectTest {
    private final ObjectMapper json = new ObjectMapper();
    private final JsonNode vectors = json.readTree(Path.of("docs/protect/vectors.json").toFile());
    private final UUID source = UUID.fromString(vectors.path("sourceId").asText());
    private final UUID requestId = UUID.fromString(vectors.at("/request/requestId").asText());
    private final UUID contextId = UUID.fromString(vectors.at("/request/contextId").asText());
    private final KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    private final Clock clock = Clock.fixed(Instant.ofEpochMilli(vectors.path("timestamp").asLong()), ZoneOffset.UTC);
    private final URI origin = URI.create("https://api.maiguard.com");
    private final List<JsonNode> requests = new ArrayList<>();
    private final MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login");
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private final Context backend = Context.backend(contextId, vectors.at("/request/networkKey").asText());

    ProtectTest() throws Exception {}

    private ProtectClient client(Transport transport) {
        return new ProtectClient(source, keys.getPrivate(), origin, 500, clock, transport);
    }

    private Decision assess(ProtectClient client) throws ProtectException {
        return client.assess(requestId, backend, Kind.LOGIN, "/login", Outcome.REQUEST);
    }

    @Test void sharedContractAndSignature() throws Exception {
        for (var vector : vectors.path("cases")) {
            var client = client((req, body) -> {
                assertEquals(origin.resolve("/v1/security/portable/application/" + source), req.uri());
                assertEquals(Duration.ofMillis(500), req.timeout().orElseThrow());
                assertEquals("POST", req.method());
                assertEquals("application/json", req.headers().firstValue("Content-Type").orElseThrow());
                assertEquals(vectors.path("timestamp").asText(), req.headers().firstValue("X-Protect-Timestamp").orElseThrow());
                assertEquals(vectors.path("body").asText(), new String(body, UTF_8));
                var signature = req.headers().firstValue("X-Protect-Signature").orElseThrow();
                assertEquals(86, signature.length());
                assertDoesNotThrow(() -> {
                    var verifier = Signature.getInstance("Ed25519");
                    verifier.initVerify(keys.getPublic());
                    verifier.update(vectors.path("signingInput").asText().getBytes(UTF_8));
                    assertTrue(verifier.verify(Base64.getUrlDecoder().decode(signature)));
                });
                return ("{\"data\":" + vector.path("decision") + "}").getBytes(UTF_8);
            });
            if (vector.path("valid").asBoolean()) assertEquals(Action.ALLOW, assess(client).action());
            else assertThrows(ProtectException.class, () -> assess(client), vector.path("name").asText());
        }
    }

    private ProtectClient server(BiConsumer<JsonNode, ObjectNode> prepare) {
        return client((req, body) -> {
            var command = assertDoesNotThrow(() -> json.readTree(body));
            requests.add(command);
            var root = json.createObjectNode();
            var data = root.putObject("data").put("requestId", command.path("requestId").asText());
            switch (command.path("operation").asText()) {
                case "assess" -> {
                    data.put("action", "ALLOW").put("recommendation", "ALLOW").putNull("actionExpiresAt");
                    data.putObject("evidence").put("status", "CORROBORATED");
                }
                case "report" -> data.put("recorded", true);
                case "rotate" -> data.put("rotated", true);
                default -> fail();
            }
            prepare.accept(command, data);
            return root.toString().getBytes(UTF_8);
        });
    }

    private void enforce(ObjectNode data, String action) {
        data.put("action", action).put("recommendation", action)
                .put("actionExpiresAt", clock.instant().plusSeconds(30).toString());
        data.withObject("/evidence").putObject("policy").put("version", 1).put("level", "CUSTOM");
    }

    private ProtectFilter filter(ProtectClient client) {
        return new ProtectFilter(client, Kind.LOGIN, "/login", req -> backend,
                req -> new ProtectFilter.Result(Outcome.SUCCEEDED, "0".repeat(64), null),
                (req, decision) -> true);
    }

    @Test void trustedLoginAndRotate() throws Exception {
        var client = server((command, result) -> {});
        var digest = client.subjectKey(Environment.TEST, new byte[32], "a∂🐈");
        assertEquals("e25a8caca5bf236798dae77b8bf3aed28be301a355f1805f026d33b44595c1da", digest);
        request.addHeader("X-MaiGuard-Protect-Session", "ignored");
        request.addHeader("X-Forwarded-For", "ignored");
        var filter = new ProtectFilter(client, Kind.LOGIN, "/login", req -> backend,
                req -> new ProtectFilter.Result(Outcome.SUCCEEDED, digest,
                        new Signals("example.com", false, null, true, null)),
                (req, decision) -> fail());
        filter.doFilter(request, response, (req, res) -> assertEquals(5, requests.size()));
        assertEquals(200, response.getStatus());
        assertEquals(5, requests.size());
        assertEquals("REQUEST", requests.get(0).path("outcome").asText());
        assertEquals("SUCCEEDED", requests.get(2).path("outcome").asText());
        assertEquals("example.com", requests.get(2).at("/signals/emailDomain").asText());
        assertFalse(requests.get(2).at("/signals/disposableEmail").booleanValue());
        assertFalse(requests.get(2).at("/signals").has("newCountry"));
        assertEquals("LOGIN", requests.get(4).path("reason").asText());
        assertNotEquals(requests.get(0).get("requestId"), requests.get(2).get("requestId"));
        for (int n : List.of(1, 3)) {
            assertEquals(requests.get(n-1).get("requestId"), requests.get(n).get("requestId"));
            assertEquals("ALLOW", requests.get(n).get("appliedAction").asText());
        }
        for (var command : requests) {
            assertFalse(command.has("sessionId"));
            assertEquals(contextId.toString(), command.get("contextId").asText());
            assertFalse(command.toString().contains("ignored"));
            assertFalse(command.toString().contains("a∂🐈"));
        }
    }

    @Test void linkedSessionKeptForAllOperations() throws Exception {
        var client = server((command, result) -> {});
        var session = UUID.randomUUID().toString();
        var context = Context.linked(contextId, session);
        var decision = client.assess(requestId, context, Kind.REGISTRATION, "/signup", Outcome.FAILED);
        client.report(context, decision, Action.ALLOW);
        client.rotate(UUID.randomUUID(), context, Reason.LOGOUT);
        for (var command : requests) assertEquals(session, command.path("sessionId").asText());
    }

    @Test void deniesBeforeController() throws Exception {
        var client = server((command, data) -> {
            if (command.has("kind")) enforce(data, "CHALLENGE");
        });
        filter(client).doFilter(request, response, (req, res) -> fail());
        assertEquals(403, response.getStatus());
        assertEquals("CHALLENGE", requests.get(1).path("appliedAction").asText());
    }

    @Test void refusesSessionAfterSuccessfulAuthentication() throws Exception {
        var client = server((command, data) -> {
            if (command.path("outcome").asText().equals("SUCCEEDED")) enforce(data, "REAUTHENTICATE");
        });
        filter(client).doFilter(request, response, (req, res) -> fail());
        assertEquals(403, response.getStatus());
        assertEquals("REAUTHENTICATE", requests.get(3).path("appliedAction").asText());
    }

    @Test void failedVerificationNeverReachesController() throws Exception {
        var client = server((command, data) -> {});
        for (var outcome : List.of(Outcome.FAILED, Outcome.RATE_EXCEEDED, Outcome.SESSION_MISMATCH)) {
            var filter = new ProtectFilter(client, Kind.SESSION, "/session", req -> backend,
                    req -> new ProtectFilter.Result(outcome, "0".repeat(64), null),
                    (req, decision) -> fail());
            var res = new MockHttpServletResponse();
            filter.doFilter(request, res, (req, r) -> fail());
            assertEquals(outcome == Outcome.RATE_EXCEEDED ? 429 : 401, res.getStatus());
        }
        assertEquals(12, requests.size());
    }

    @Test void noReceiptForUnappliedRestriction() throws Exception {
        var client = server((command, data) -> enforce(data, "CHALLENGE"));
        var filter = new ProtectFilter(client, Kind.LOGIN, "/login", req -> backend, req -> fail(),
                (req, decision) -> false);
        filter.doFilter(request, response, (req, res) -> fail());
        assertEquals(403, response.getStatus());
        assertEquals(1, requests.size());
    }

    @Test void rotationFailureNeverReachesController() throws Exception {
        var client = server((command, data) -> data.put("rotated", false));
        filter(client).doFilter(request, response, (req, res) -> fail());
        assertEquals(503, response.getStatus());
        assertEquals(5, requests.size());
    }

    @Test void controllerFailuresPropagate() {
        var client = server((command, data) -> {});
        assertThrows(IOException.class, () -> filter(client).doFilter(request, response, (req, res) -> {
            throw new IOException("controller failure");
        }));
        assertEquals(5, requests.size());
    }

    @Test void rejectsBadInputsBeforeSending() {
        var client = client((req, body) -> fail());
        assertThrows(IllegalArgumentException.class, () -> Context.linked(contextId, "not-a-session"));
        assertThrows(IllegalArgumentException.class, () -> Context.backend(new UUID(0, 0), backend.networkKey()));
        assertThrows(IllegalArgumentException.class, () -> Context.backend(contextId, null));
        assertThrows(IllegalArgumentException.class, () -> Context.backend(contextId, "A".repeat(64)));
        var missing = new Context(contextId, null, null, null, null, null);
        assertThrows(IllegalArgumentException.class, () -> client.assess(requestId, missing, Kind.LOGIN, "/login", Outcome.REQUEST));
        assertThrows(IllegalArgumentException.class, () -> new Signals("a@b.co", null, null, null, null));
        assertThrows(IllegalArgumentException.class, () -> new Signals("a.co\n", null, null, null, null));
        var same = new Context(contextId, null, contextId, backend.networkKey(), null, null);
        assertThrows(IllegalArgumentException.class, () -> client.assess(requestId, same, Kind.LOGIN, "/login", Outcome.REQUEST));
        var invalid = new Context(contextId, null, null, backend.networkKey(), null, new Signals(null, null, true, null, null));
        assertThrows(IllegalArgumentException.class, () -> client.assess(requestId, invalid, Kind.LOGIN, "/login", Outcome.REQUEST));
        assertThrows(IllegalArgumentException.class, () -> client.assess(requestId, backend, Kind.LOGIN, "/login", Outcome.SUCCEEDED));
        assertThrows(IllegalArgumentException.class, () -> client.assess(requestId, backend, Kind.LOGIN, "/login", Outcome.SESSION_MISMATCH));
        for (var route : List.of("/a//b", "/../login", "login", "/login?q=1", "/login\n")) {
            assertThrows(IllegalArgumentException.class, () -> client.assess(requestId, backend, Kind.LOGIN, route, Outcome.REQUEST));
        }
        for (var url : List.of("http://example.org", "https://a:b@example.org", "https://example.org/a", "https://example.org?")) {
            assertThrows(IllegalArgumentException.class, () -> new ProtectClient(source, keys.getPrivate(), URI.create(url), 1000));
        }
        assertThrows(IllegalArgumentException.class, () -> new ProtectClient(source, keys.getPrivate(), origin, 10001));
        assertThrows(IllegalArgumentException.class, () -> new ProtectClient(source,
                KeyPairGenerator.getInstance("Ed448").generateKeyPair().getPrivate()));
    }

    @Test void requiresVerifiedDeviceAndRestriction() throws Exception {
        var client = server((command, data) -> {
            enforce(data, "RESTRICT_DEVICE");
            data.putObject("deviceRestriction").put("id", UUID.randomUUID().toString())
                    .put("expiresAt", clock.instant().plusSeconds(60).toString());
        });
        assertThrows(ProtectException.class, () -> assess(client));
        var verified = new Context(contextId, null, UUID.randomUUID(), null, null, null);
        var decision = client.assess(requestId, verified, Kind.LOGIN, "/login", Outcome.REQUEST);
        assertEquals(Action.RESTRICT_DEVICE, decision.action());
        assertNotNull(decision.restrictionId());
    }

    @Test void rejectsUnsafeDecisions() {
        assertThrows(ProtectException.class, () -> assess(server((command, data) -> enforce(data, "RATE_LIMIT"))));
        assertThrows(ProtectException.class, () -> assess(server((command, data) -> enforce(data, "REAUTHENTICATE"))));
        assertThrows(ProtectException.class, () -> assess(server((command, data) -> {
            enforce(data, "CHALLENGE");
            data.withObject("/evidence").put("status", "LOW_RISK");
        })));
        assertThrows(ProtectException.class, () -> assess(server((command, data) -> {
            enforce(data, "CHALLENGE");
            data.withObject("/evidence/policy").put("level", "OBSERVE");
        })));
    }

    @Test void rejectedEvidenceStopsLogin() throws Exception {
        var client = client((req, body) -> { throw new ProtectException("Missing evidence", 422); });
        filter(client).doFilter(request, response, (req, res) -> fail());
        assertEquals(503, response.getStatus());
    }

    @Test void malformedResponsesFailClosed() throws Exception {
        for (var malformed : List.of("", "null", "[]", "{\"data\":{},\"data\":{}}", "{}{}")) {
            var res = new MockHttpServletResponse();
            filter(client((req, body) -> malformed.getBytes(UTF_8))).doFilter(request, res, (r,s) -> fail());
            assertEquals(503, res.getStatus());
        }
        filter(server((command, data) -> data.put("recorded", "true"))).doFilter(request, response, (r,s) -> fail());
        assertEquals(503, response.getStatus());
    }

    @Test void boundedResponse() {
        var body = new LimitedBody();
        body.onSubscribe(new Flow.Subscription() {
            public void request(long n) {}
            public void cancel() {}
        });
        body.onNext(List.of(ByteBuffer.allocate(16000), ByteBuffer.allocate(385)));
        assertThrows(CompletionException.class, () -> body.getBody().toCompletableFuture().join());
    }
}
