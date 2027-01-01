package com.maiguard.protect;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.*;

@FunctionalInterface
interface Transport {
    byte[] send(HttpRequest request, byte[] body) throws ProtectException;

    static Transport https(Duration timeout) {
        HttpClient http = HttpClient.newBuilder()
                .connectTimeout(timeout).followRedirects(HttpClient.Redirect.NEVER).build();
        return (request, body) -> {
            var pending = http.sendAsync(request, info -> new LimitedBody());
            try {
                // On Java 17 the request timeout alone does not bound slow response bodies.
                var response = pending.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
                if (response.statusCode() / 100 != 2) {
                    throw new ProtectException("Protect rejected the request", response.statusCode());
                }
                return response.body();
            } catch (InterruptedException interrupted) {
                pending.cancel(true);
                Thread.currentThread().interrupt();
                throw new ProtectException("Protect call interrupted");
            } catch (TimeoutException | ExecutionException | CancellationException failed) {
                pending.cancel(true);
                throw new ProtectException("Protect unavailable");
            }
        };
    }
}

final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
    private final CompletableFuture<byte[]> result = new CompletableFuture<>();
    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    private Flow.Subscription subscription;

    public CompletionStage<byte[]> getBody() { return result; }

    public void onSubscribe(Flow.Subscription stream) {
        subscription = stream;
        stream.request(Long.MAX_VALUE);
    }

    public void onNext(List<ByteBuffer> chunks) {
        for (var chunk : chunks) {
            if (chunk.remaining() > 16384 - buffer.size()) {
                subscription.cancel();
                result.completeExceptionally(new IOException("Oversized Protect response"));
                return;
            }
            byte[] bytes = new byte[chunk.remaining()];
            chunk.get(bytes);
            buffer.writeBytes(bytes);
        }
    }

    public void onComplete() { result.complete(buffer.toByteArray()); }
    public void onError(Throwable error) { result.completeExceptionally(error); }
}
