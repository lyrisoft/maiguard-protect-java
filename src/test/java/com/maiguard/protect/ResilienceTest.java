package com.maiguard.protect;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpRequest;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import static com.maiguard.protect.ProtectClient.*;
import static org.junit.jupiter.api.Assertions.*;

/** Local synthetic login exercise. Stalls use unsigned empty requests to a loopback socket only. */
class ResilienceTest {
    private enum Mode { WARMUP, HEALTHY, OUTAGE, TIMEOUT, RECOVERED, ROTATION_OUTAGE }
    private static final int WORKERS = 8;
    private static final int TIMEOUT_MS = 100;
    private final ObjectMapper json = new ObjectMapper();
    private final AtomicInteger calls = new AtomicInteger();
    private volatile Mode mode;

    @Test @Timeout(45)
    void concurrentLoginRecovery() throws Exception {
        var peers = new ConcurrentLinkedQueue<HttpExchange>();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 32);
        server.createContext("/", exchange -> {
            peers.add(exchange);
            exchange.sendResponseHeaders(200, 3);
            exchange.getResponseBody().write(1);
            exchange.getResponseBody().flush();
        });
        var workers = Executors.newFixedThreadPool(WORKERS);
        try {
            server.start();
            var local = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
            var slow = Transport.https(Duration.ofMillis(TIMEOUT_MS));
            var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPrivate();
            var client = new ProtectClient(UUID.randomUUID(), key, URI.create("https://protect.invalid"),
                    TIMEOUT_MS, Clock.systemUTC(), (request, body) -> {
                calls.incrementAndGet();
                if (mode == Mode.TIMEOUT) {
                    var probe = HttpRequest.newBuilder(local).timeout(request.timeout().orElseThrow()).build();
                    return slow.send(probe, new byte[0]);
                }
                if (mode == Mode.OUTAGE) throw new ProtectException("Unavailable", 503);
                var command = assertDoesNotThrow(() -> json.readTree(body));
                var root = json.createObjectNode();
                var data = root.putObject("data").put("requestId", command.path("requestId").asText());
                switch (command.path("operation").asText()) {
                    case "assess" -> data.put("action", "ALLOW").put("recommendation", "ALLOW")
                            .putNull("actionExpiresAt").putObject("evidence").put("status", "LOW_RISK");
                    case "report" -> data.put("recorded", true);
                    case "rotate" -> {
                        if (mode == Mode.ROTATION_OUTAGE) throw new ProtectException("Unavailable", 503);
                        data.put("rotated", true);
                    }
                    default -> fail();
                }
                return assertDoesNotThrow(() -> json.writeValueAsBytes(root));
            });
            var filter = new ProtectFilter(client, Kind.LOGIN, "/login",
                    request -> Context.backend(UUID.randomUUID(), "a".repeat(64)),
                    request -> {
                        request.setAttribute("verified", true);
                        return new ProtectFilter.Result(Outcome.SUCCEEDED, "b".repeat(64), null);
                    }, (request, decision) -> fail());
            for (var scenario : Mode.values()) {
                mode = scenario;
                calls.set(0);
                boolean early = scenario == Mode.OUTAGE || scenario == Mode.TIMEOUT;
                boolean unavailable = early || scenario == Mode.ROTATION_OUTAGE;
                int count = scenario == Mode.WARMUP || scenario == Mode.ROTATION_OUTAGE ? WORKERS : 128;
                Callable<Long> attempt = () -> {
                    var request = new MockHttpServletRequest("POST", "/login");
                    var response = new MockHttpServletResponse();
                    var grants = new AtomicInteger();
                    long start = System.nanoTime();
                    filter.doFilter(request, response, (req, res) -> grants.incrementAndGet());
                    long elapsed = System.nanoTime() - start;
                    assertEquals(unavailable ? 503 : 200, response.getStatus());
                    assertEquals(unavailable ? 0 : 1, grants.get());
                    assertEquals(!early, request.getAttribute("verified") != null);
                    return elapsed;
                };
                var samples = new java.util.ArrayList<Long>();
                for (var result : workers.invokeAll(java.util.Collections.nCopies(count, attempt))) {
                    samples.add(result.get());
                }
                assertEquals(count * (early ? 1 : 5), calls.get());
                if (scenario == Mode.TIMEOUT) assertFalse(peers.isEmpty());
                if (count > WORKERS) {
                    samples.sort(Long::compare);
                    System.out.printf(Locale.ROOT, "java %s n=%d concurrency=%d p95Ms=%.2f p99Ms=%.2f unavailable=%d%n",
                            scenario, count, WORKERS, percentile(samples, .95), percentile(samples, .99),
                            unavailable ? count : 0);
                }
            }
        } finally {
            workers.shutdownNow();
            peers.forEach(HttpExchange::close);
            server.stop(0);
        }
    }

    private static double percentile(List<Long> times, double p) {
        return times.get((int) Math.ceil(times.size() * p) - 1) / 1_000_000.0;
    }
}
