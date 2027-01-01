# MaiGuard Protect for Java

Protect signup, login and other sensitive requests on a Java 17+ server. The blocking filter works with Jakarta Servlet 6 and Spring Boot servlet applications. You can also use `ProtectClient` directly. For reactive applications, move blocking calls off the event loop.

## Install from GitHub Packages

Add the GitHub Packages repository and dependency to your application's POM. Use a JDK and Maven 3.9+.

```xml
<repositories>
  <repository>
    <id>github</id>
    <url>https://maven.pkg.github.com/lyrisoft/maiguard-protect-java</url>
  </repository>
</repositories>
<dependencies>
  <dependency>
    <groupId>com.maiguard</groupId>
    <artifactId>maiguard-protect-java</artifactId>
    <version>0.1.1</version>
  </dependency>
</dependencies>
```

Add this server to your private Maven settings (`~/.m2/settings.xml`). Set `GITHUB_PACKAGES_USER` to your GitHub username and provide `GITHUB_PACKAGES_TOKEN` through your secret store. The package is public. Maven downloads through GitHub Packages still require authentication. For local installation, GitHub requires a [classic personal access token](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry#authenticating-to-github-packages) with `read:packages` and access to the repository.

```xml
<settings>
  <servers>
    <server>
      <id>github</id>
      <username>${env.GITHUB_PACKAGES_USER}</username>
      <password>${env.GITHUB_PACKAGES_TOKEN}</password>
    </server>
  </servers>
</settings>
```

To test and build from source, run `mvn clean verify` at the root of this repository. To install into your local Maven cache, run `mvn clean install`. The [test vectors](docs/protect/vectors.json) ship with the source. Source builds require no GitHub Packages credentials.

## Publish a release

Run `mvn clean verify` locally on the commit you intend to publish. Then run **Publish Protect Java to GitHub Packages** from `main` and enter that commit SHA. The workflow builds and publishes the POM, binary JAR, sources and Javadocs.

## Connect a signed source

1. Set up a signed application source in Protect for **Test**. Register its Ed25519 public key and approve the route and flow, for example `/login` and `LOGIN`.
2. Start with observation. Select a managed policy or create custom signup or login rules. Check the decisions and reports in **Sessions & devices** before enabling enforcement.
3. Keep the private key on your server. Load an Ed25519 `PrivateKey` from your key store. Create one client per application source. Use separate keys and sources for **Live**. Keep the server clock in sync.

```java
import com.maiguard.protect.ProtectClient;
import com.maiguard.protect.ProtectClient.*;
import com.maiguard.protect.ProtectFilter;

// sourceId is a UUID. signingKey is the source's Ed25519 private key.
var client = new ProtectClient(sourceId, signingKey);
```

## Protect a Spring Boot login endpoint

Register the filter after session, CSRF and rate limit checks and **before** anything that issues access. Use a dedicated POST endpoint. Make sure every path that can issue the same session gets the same checks. If a framework filter handles authentication earlier, move the integration into that authentication flow with the direct client.

The example uses your own `LoginService` for reading the server session, checking credentials and starting any extra challenges. Its verifier must leave access pending. The controller is responsible for issuing a session after the filter passes.

```java
@Bean
FilterRegistrationBean<ProtectFilter> loginFilter(ProtectClient client, LoginService logins) {
    var filter = new ProtectFilter(client, Kind.LOGIN, "/login",
        request -> Context.backend(logins.contextId(request), logins.trustedNetworkKey(request)),
        request -> {
            var account = logins.verifyWithoutIssuingSession(request);
            if (account == null) {
                return new ProtectFilter.Result(Outcome.FAILED, null, null);
            }
            String subjectKey = client.subjectKey(Environment.TEST,
                logins.subjectSecret(), account.id().toString());
            request.setAttribute("verifiedAccount", account);
            return new ProtectFilter.Result(Outcome.SUCCEEDED, subjectKey,
                new Signals(null, null, null, logins.isNewDevice(request, account), null));
        },
        (request, decision) -> logins.applyRestriction(request, decision));

    var registration = new FilterRegistrationBean<>(filter);
    registration.addUrlPatterns("/login");
    registration.setDispatcherTypes(jakarta.servlet.DispatcherType.REQUEST);
    return registration;
}
```

Import `org.springframework.context.annotation.Bean` and `org.springframework.boot.web.servlet.FilterRegistrationBean`. With plain Servlet, register the same filter with `ServletContext.addFilter` and map it to the protected endpoint. The filter protects every mapped request. It uses the configured route for Protect, never the incoming URL.

- Implement `trustedNetworkKey` in your app. Use HMAC-SHA256 over a stable network identifier from trusted infrastructure with a dedicated server secret per environment. Return 64 lowercase hex characters. Alternatively use `new Context(contextId, null, verifiedDeviceRef, null, null, null)` with an independently verified device UUIDv4 distinct from the context ID. Keep the chosen evidence consistent. Missing both prevents the assessment. A direct API call returns HTTP 422 with no decision.
- `contextId` must come from server storage. Use a random UUIDv4 per session, keep it across attempts and replace it on logout, successful login or account change. Fresh assessments renew expired or rotated backend sessions while retaining history. Generate a separate random secret of at least 32 bytes for `subjectSecret()`.
- In the controller, require the verified account attribute, replace the local session ID, create a new Protect context and issue access. Do not accept a second account identity from the body. Read credentials only once. Never store passwords in request attributes.
- `applyRestriction` must act immediately and return true only if it actually applied the requested action. For example, start a challenge and store it in the pending session. The filter blocks the current request even if the handler returns false. Callbacks must be thread-safe and leave the response unwritten.
- For registration, use `Kind.REGISTRATION` with the approved signup route. Put validated checks in the initial context so a challenge can happen **before** signup succeeds. For example, use `new Signals("example.com", false, true, null, null)` for a known domain, disposable email result and name risk. Never send the address or name. Use null for unknown checks and omit the signals object when all are unknown. Create the account only in the downstream handler.

## Use a mobile or browser session

For a route linked to a client SDK, use this resolver in place of the backend-only resolver. Reject missing or duplicate headers. Never switch to backend-only mode after a session fails.

```java
request -> {
    var values = java.util.Collections.list(request.getHeaders("X-MaiGuard-Protect-Session"));
    if (values.size() != 1) throw new IllegalArgumentException("Expected one Protect session");
    return Context.linked(logins.contextId(request), values.get(0));
}
```

A linked session provides a hint. It cannot prove identity. Only include a device reference when your own server has independently verified device continuity. Use the full `Context(contextId, sessionId, deviceRef, networkKey, subjectKey, signals)` constructor for additional checks. Use a server-derived 64-character lowercase hex digest for networkKey. Never trust a forwarded IP or device header.

## What the filter does

It assesses the request before verification and again with the server's result. It reports each allowed or applied action. Only `SUCCEEDED` with both checks allowed can continue. Login also requires a successful Protect rotation. A recommendation alone cannot restrict access.

| Result | HTTP response |
| --- | --- |
| Invalid session header rejected by the resolver | 400 |
| Failed verification or session mismatch | 401 |
| Protect restriction | 403 |
| Rate limit reached | 429 |
| Protect call failed, timed out or returned an invalid decision or receipt | 503 |

The default origin is `https://api.maiguard.com`. The timeout is one second per API call. A login can require five calls. Size your server's request timeout and concurrency limits accordingly. You can pass a trusted HTTPS origin and a timeout from 1 to 10000 milliseconds to the four-argument client constructor. The client rejects redirects and bounds response bodies to 16 KiB.

For direct integrations, call `assess`, apply only the returned `action` immediately, then call `report` with the same context and the action actually applied. Use a fresh request UUID for each assessment. After a successful login or at logout and account change, call `rotate` with a new request UUID, the old context and the corresponding reason. Stop access on any error. There are no automatic retries. If you retry, reuse the exact same request ID and payload. See the [shared API contract](docs/protect/contract.md).

## Test outage handling locally

With dependencies cached, run `mvn -o test -Dtest=ResilienceTest`. The test exercises a shared Servlet filter with eight workers and 128 logins per phase. It prints p95 and p99 in milliseconds for healthy, unavailable, slow and recovered service. It also interrupts rotation after a successful credential check and verifies that the application withholds access. All decisions are simulated. The timeout test sends only unsigned, empty requests to a local loopback server. Set your application deadline to cover the five calls in a successful login plus local verification and network overhead.
