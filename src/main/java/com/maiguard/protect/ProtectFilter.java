package com.maiguard.protect;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.Objects;
import java.util.UUID;
import static com.maiguard.protect.ProtectClient.*;

/**
 * Map one instance to each protected route. Only the downstream handler can issue access.
 * Supply thread-safe callbacks. Neither the resolver nor verifier should commit a response.
 */
public final class ProtectFilter extends HttpFilter {
    /** Resolve trusted backend state. Throw IllegalArgumentException for an invalid session header. */
    @FunctionalInterface public interface Resolver {
        Context resolve(HttpServletRequest request);
    }

    /** Verify credentials without issuing a session or making irreversible changes. */
    @FunctionalInterface public interface Verifier {
        Result verify(HttpServletRequest request) throws IOException, ServletException;
    }

    /** Confirm enforcement only after actually applying the requested action. */
    @FunctionalInterface public interface Handler {
        boolean apply(HttpServletRequest request, Decision decision) throws IOException, ServletException;
    }

    /** Server result. Null fields retain the corresponding checks from the original context. */
    public record Result(Outcome outcome, String subjectKey, Signals signals) {
        public Result {
            if (outcome == null || outcome == Outcome.REQUEST) throw new IllegalArgumentException("Expected final outcome");
        }

        @Override public String toString() { return "Protect result"; }
    }

    private final ProtectClient client;
    private final Kind kind;
    private final String route;
    private final Resolver resolver;
    private final Verifier verifier;
    private final Handler handler;

    public ProtectFilter(ProtectClient client, Kind kind, String route, Resolver resolver, Verifier verifier, Handler handler) {
        ProtectClient.validateRoute(route);
        this.client = Objects.requireNonNull(client);
        this.kind = Objects.requireNonNull(kind);
        this.route = route;
        this.resolver = Objects.requireNonNull(resolver);
        this.verifier = Objects.requireNonNull(verifier);
        this.handler = Objects.requireNonNull(handler);
    }

    @Override protected void doFilter(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        response.setHeader("Cache-Control", "no-store");
        Context context;
        try {
            context = Objects.requireNonNull(resolver.resolve(request));
        } catch (IllegalArgumentException invalid) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        try {
            if (!evaluate(request, response, context, Outcome.REQUEST)) return;
            Result result = verifier.verify(request);
            var bound = new Context(context.contextId(), context.sessionId(), context.deviceRef(),
                    context.networkKey(), result.subjectKey() == null ? context.subjectKey() : result.subjectKey(),
                    result.signals() == null ? context.signals() : result.signals());
            if (!evaluate(request, response, bound, result.outcome())) return;
            if (result.outcome() != Outcome.SUCCEEDED) {
                response.sendError(result.outcome() == Outcome.RATE_EXCEEDED ? 429 : HttpServletResponse.SC_UNAUTHORIZED);
                return;
            }
            if (kind == Kind.LOGIN) client.rotate(UUID.randomUUID(), bound, Reason.LOGIN);
        } catch (ProtectException | IllegalArgumentException unavailable) {
            response.sendError(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
            return;
        }
        chain.doFilter(request, response);
    }

    private boolean evaluate(HttpServletRequest request, HttpServletResponse response, Context context, Outcome outcome)
            throws IOException, ServletException {
        var decision = client.assess(UUID.randomUUID(), context, kind, route, outcome);
        if (decision.action() == Action.ALLOW) {
            client.report(context, decision, Action.ALLOW);
            return true;
        }
        if (handler.apply(request, decision)) client.report(context, decision, decision.action());
        response.sendError(decision.action() == Action.RATE_LIMIT ? 429 : HttpServletResponse.SC_FORBIDDEN);
        return false;
    }
}
