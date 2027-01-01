package com.maiguard.protect;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.*;
import java.net.http.HttpRequest;
import java.time.Duration;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.*;
import static org.junit.jupiter.api.Assertions.*;

/** Exercise the actual JDK streaming transport. No signed requests or real credentials. */
class TransportTest {
    private final HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    private final URI origin = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    private final byte[] body = new byte[] {1, 2, 3};

    TransportTest() throws IOException {}

    private HttpRequest request() {
        return HttpRequest.newBuilder(origin).POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
    }

    @AfterEach void close() { server.stop(0); }

    @Test void readsBody() throws Exception {
        server.createContext("/", exchange -> {
            var bytes = exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        assertArrayEquals(body, Transport.https(Duration.ofSeconds(2)).send(request(), body));
    }

    @Test void neverFollowsRedirects() {
        var requests = new AtomicInteger();
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            exchange.getResponseHeaders().set("Location", "/second");
            exchange.sendResponseHeaders(307, -1);
            exchange.close();
        });
        server.start();
        var transport = Transport.https(Duration.ofSeconds(2));
        assertEquals(307, assertThrows(ProtectException.class, () -> transport.send(request(), body)).status());
        assertEquals(1, requests.get());
    }

    @Test void boundsSlowResponseBody() {
        var release = new CountDownLatch(1);
        server.createContext("/", exchange -> {
            exchange.sendResponseHeaders(200, 3);
            exchange.getResponseBody().write(1);
            exchange.getResponseBody().flush();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                exchange.close();
            }
        });
        server.start();
        var transport = Transport.https(Duration.ofMillis(300));
        try {
            assertTimeout(Duration.ofSeconds(3), () ->
                    assertThrows(ProtectException.class, () -> transport.send(request(), body)));
        } finally {
            release.countDown();
        }
    }
}
