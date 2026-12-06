# Calling OAuth-protected APIs with oauth-service-client

*Guide · oauth-service-client 1.1.0 · Java 8 and Java 21+ · Updated 6 December 2026*

This guide is for Java developers whose backend calls OAuth-protected APIs such as DocuSign, Salesforce, Jira,
Microsoft Graph or Okta, with no user at the keyboard. It covers adding the library, describing each service once,
making calls, handling answers and errors, and setting up eight common services.

- **You describe the service, the library does the OAuth.** You build a `ClientInfo` once per service and tenant
  and call `post(url, json)`. The library gets the access token, caches it, attaches it, and renews it shortly
  before it expires.
- **One token per service, tenant, user and scopes.** Tokens are cached for the whole JVM, so threads and client
  instances share them, and a renewal happens once however many threads need it.
- **Every answer comes back.** You get each HTTP answer with its status, a 404 or a 500 included. Only failures with
  no answer throw: the token request was refused, the connection failed, the call ran out of time.
- **Two flavors, one API.** `1.1.0` is for Java 21 and newer, and `1.1.0-jdk8` for Java 8 to 20. Every example below
  compiles against both.

---

## Contents

1. [What you need](#what-you-need)
2. [Which version](#which-version)
3. [Dependencies](#dependencies)
4. [Quick start](#quick-start)
5. [Describing a service](#describing-a-service)
6. [Grants and client authentication](#grants-and-client-authentication)
7. [Making calls](#making-calls)
8. [Answers and errors](#answers-and-errors)
9. [Tokens and the cache](#tokens-and-the-cache)
10. [Timeouts, retries and limits](#timeouts-retries-and-limits)
11. [Security](#security)
12. [Service by service](#service-by-service)
13. [Testing your app](#testing-your-app)
14. [Versions](#versions)
15. [References](#references)

---

## What you need

- **Java 8 or newer.** Use `1.1.0` on Java 21 and newer, and `1.1.0-jdk8` on Java 8 to 20. Calls with the PATCH method
  need Java 11 or newer.
- **Maven or Gradle.** The library is published to `https://repo.primelogiclab.io/releases`, which anyone can read
  without signing in. [Its page there](https://repo.primelogiclab.io/#/releases/io/primelogiclab/oauth-service-client)
  lists both flavors, with a snippet to copy for Maven or Gradle. Its one dependency, Caffeine, and the two annotation libraries Caffeine brings along come from
  Maven Central (see [Dependencies](#dependencies)).
- **An app registration at the service.** The service's admin console gives you a client ID and one of these:
  - a client secret;
  - a private key, RSA or EC, as a PEM file or in a keystore, with the public key or certificate uploaded to the
    service;
  - a client certificate, for mutual TLS.
- **The service's token endpoint.** For example `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`.
  For services that publish OpenID Connect or RFC 8414 metadata, the issuer URL is enough. The library then reads
  the token endpoint from the metadata.

## Which version

| Your app runs on | Version | Built for | Brings along |
| --- | --- | --- | --- |
| Java 21 or later | `1.1.0` | Java 21 | Caffeine 3.3.1 |
| Java 8 to 20 | `1.1.0-jdk8` | Java 8 | Caffeine 2.9.3 |

Both flavors are built from the same source and have the same API. The `-jdk8` flavor also runs on newer JDKs, but
an app on Java 21 or newer should use `1.1.0`. When you update, keep the `-jdk8` suffix if you have it: a version
without it needs Java 21.

PATCH is the only difference at run time. `HttpURLConnection` can't send it, so the library sends it with Java's
`java.net.http` client, which exists from Java 11 on. On Java 8, a PATCH call fails with a clear error.

## Dependencies

oauth-service-client needs one library at run time, Caffeine, which keeps the token cache. Caffeine brings two small
annotation libraries with it. Each flavor has its own set of three, and each version below links to its page on Maven
Central:

| Library | With `1.1.0` | With `1.1.0-jdk8` | License |
| --- | --- | --- | --- |
| Caffeine | [3.3.1](https://central.sonatype.com/artifact/com.github.ben-manes.caffeine/caffeine/3.3.1) | [2.9.3](https://central.sonatype.com/artifact/com.github.ben-manes.caffeine/caffeine/2.9.3) | Apache 2.0 |
| JSpecify, from Caffeine | [1.0.1](https://central.sonatype.com/artifact/org.jspecify/jspecify/1.0.1) | Not used | Apache 2.0 |
| Checker Framework annotations, from Caffeine | Not used | [3.19.0](https://central.sonatype.com/artifact/org.checkerframework/checker-qual/3.19.0) | MIT |
| Error Prone annotations, from Caffeine | [2.50.0](https://central.sonatype.com/artifact/com.google.errorprone/error_prone_annotations/2.50.0) | [2.10.0](https://central.sonatype.com/artifact/com.google.errorprone/error_prone_annotations/2.10.0) | Apache 2.0 |

Their Maven coordinates, for a mirror or an allow list:

```text
# 1.1.0 (Java 21 or later)
com.github.ben-manes.caffeine:caffeine:3.3.1
org.jspecify:jspecify:1.0.1
com.google.errorprone:error_prone_annotations:2.50.0

# 1.1.0-jdk8 (Java 8 to 20)
com.github.ben-manes.caffeine:caffeine:2.9.3
org.checkerframework:checker-qual:3.19.0
com.google.errorprone:error_prone_annotations:2.10.0
```

All three come from Maven Central, not from `https://repo.primelogiclab.io/releases`, which holds only
oauth-service-client itself. How they reach your build:

- **Maven** fetches them by itself: it looks in Maven Central by default, so the quick start's `pom.xml` adds only the
  primelogiclab repository.
- **Gradle** fetches them through `mavenCentral()`, which the quick start's `repositories` block lists first. Keep it
  there.
- **A company mirror** (Nexus, Artifactory and the like) that proxies Maven Central serves them as it is. A mirror that
  holds only approved artifacts needs your flavor's three added, as well as oauth-service-client.
- **No build tool:** put four jars on the classpath, oauth-service-client and your flavor's three. Download them from
  the pages linked above, or straight from `https://repo1.maven.org/maven2/` under the group and artifact path, for
  example `com/github/ben-manes/caffeine/caffeine/3.3.1/caffeine-3.3.1.jar`.

If your app already uses Caffeine, your build picks one Caffeine version for both. The library is built and tested
with the versions above. Caffeine 2.9 is the last line that runs on Java 8, which is why the `-jdk8` flavor stays on
it. To see which versions your build picked, run `mvn dependency:tree`, or
`gradle dependencies --configuration runtimeClasspath` (with your project's Gradle wrapper if it has one).

## Quick start

### 1. Add the repository and the dependency

Maven:

```xml
<repositories>
    <repository>
        <id>primelogiclab-releases</id>
        <url>https://repo.primelogiclab.io/releases</url>
        <snapshots><enabled>false</enabled></snapshots>
    </repository>
</repositories>

<dependencies>
    <dependency>
        <groupId>io.primelogiclab</groupId>
        <artifactId>oauth-service-client</artifactId>
        <version>1.1.0</version> <!-- 1.1.0-jdk8 on Java 8 to 20 -->
    </dependency>
</dependencies>
```

Gradle:

```groovy
repositories {
    mavenCentral()
    maven { url 'https://repo.primelogiclab.io/releases' }
}

dependencies {
    implementation 'io.primelogiclab:oauth-service-client:1.1.0' // 1.1.0-jdk8 on Java 8 to 20
}
```

### 2. Describe the service

A `ClientInfo` holds everything needed to get tokens for one service and one tenant. Build it from your own
configuration. This one uses the client credentials grant with a secret, which most services support:

```java
import io.primelogiclab.oauthclient.ClientInfo;

ClientInfo items = ClientInfo.forTenant("items", "acme")          // service name and tenant: your own labels
        .tokenUrl("https://auth.example.com/oauth2/token")
        .clientId(clientId)
        .clientSecret(clientSecret)
        .scope("items.read", "items.write")
        .allowedHost("api.example.com")                            // the token goes nowhere else
        .build();
```

`build()` checks every setting and throws one `IllegalArgumentException` that lists all the problems. Secrets are
never in the message.

### 3. Make a call

```java
import io.primelogiclab.oauthclient.OAuthServiceClient;
import io.primelogiclab.oauthclient.ServiceResponse;

try (OAuthServiceClient service = new OAuthServiceClient()) {
    service.initialize(items);
    ServiceResponse created = service.post("https://api.example.com/v1/items", "{\"name\":\"First item\"}");
    if (created.isSuccessful()) {
        System.out.println("Created: " + created.getBody());
    } else {
        System.out.println("HTTP " + created.getStatus() + ": " + created.getBody());
    }
}
```

The first call gets a token from `https://auth.example.com/oauth2/token`, caches it, and sends the POST with
`Authorization: Bearer ...`. Later calls reuse the token until about 5 minutes before it expires, then the library
gets a new one. If the token request fails, the call throws `OAuthServiceException`, and
[Answers and errors](#answers-and-errors) explains what it holds.

## Describing a service

### One service, one tenant

```java
ClientInfo perTenant = ClientInfo.forTenant("docusign", tenantCode)   // one integration per tenant
        // ...
        .build();
ClientInfo shared = ClientInfo.global("salesforce")                  // one integration for all tenants
        // ...
        .build();
```

The service name and the tenant are your own labels. They name the cached token, and nothing sends them anywhere.
Use `forTenant` when each of your tenants has its own registration or credentials at the service, and `global` when
one registration serves everyone. Global is a flag, not a tenant called "GLOBAL", so a real tenant with that code
can't collide with it.

A `ClientInfo` is immutable and thread-safe. Keep one per service and tenant, for example in a map, and pass it to
`initialize`. You can call `initialize` again, for example after rotating a secret.

### Where the token comes from

Set one of these:

- **`tokenUrl("https://...")`:** the token endpoint, when you know it.
- **`issuer("https://...")`:** the authorization server's issuer. The library reads the token endpoint from the
  server's metadata, first OpenID Connect discovery (`/.well-known/openid-configuration`), then RFC 8414
  (`/.well-known/oauth-authorization-server`). The document must name that issuer exactly, so it can't point your
  credentials at another server.
- **`metadataUrl("https://...")`:** the metadata document itself, when it isn't at a well-known location.

Metadata is kept for a day for the whole JVM. If a refresh fails, the copy already held stays in use, so a metadata
outage doesn't stop token requests.

```java
ClientInfo graph = ClientInfo.global("graph")
        .issuer("https://login.microsoftonline.com/" + directoryId + "/v2.0")
        .clientId(applicationId)
        .clientSecret(secret)
        .scope("https://graph.microsoft.com/.default")
        .build();
```

### Scopes

`scope(...)` sets the default scopes, one per argument. When only the calling code knows which scopes a call needs,
pass them with the request instead. They replace the defaults for that token, and each scope set gets a token of its
own:

```java
service.request(ServiceRequest.get(usersUrl).scopes("https://graph.microsoft.com/.default"));
```

### Extra token request fields, and your own data

- **`tokenParameter(name, value)`** adds a field to the token request, such as Auth0's and Vertex's `audience`. Names
  the library sets itself (`grant_type`, `scope`, `client_id`, ...) are refused.
- **`attribute(name, value)`** keeps your own data with the `ClientInfo`, such as an account ID or a base URL. It is
  never sent. Read it back with `getAttribute(name)`.

### Builder settings at a glance

| Setting | Needed for | What it does |
| --- | --- | --- |
| `forTenant(service, tenant)` or `global(service)` | always | Names the cached token |
| `tokenUrl`, or `issuer` / `metadataUrl` | always, one of them | Where token requests go |
| `grant` | optional | `CLIENT_CREDENTIALS` (default), `JWT_BEARER` or `REFRESH_TOKEN` |
| `clientId` | always | The registered client ID |
| `clientSecret`, `clientSecretInBody` | secret clients | The secret, in a Basic header by default, in the form with `clientSecretInBody(true)` |
| `signingKey` | JWT bearer, `private_key_jwt` | The key that signs assertions |
| `signingAlgorithm` | optional | `PS256` for RSA keys that should sign with RSASSA-PSS |
| `clientCertificate` | mutual TLS | The key and certificate for the TLS handshake |
| `subject` | JWT bearer, refresh token | The user the token is for |
| `assertionAudience` | JWT bearer | The assertion's `aud` |
| `assertionClaim(name, value)` | optional | Extra claims in the assertion, such as DocuSign's `scope` |
| `refreshToken` | refresh token grant | The refresh token from an earlier consent |
| `scope(...)` | optional | Default scopes |
| `tokenParameter(name, value)` | optional | Extra fields in the token request |
| `attribute(name, value)` | optional | Your own data, never sent |
| `allowedHost(...)` | recommended | Hosts the token may be sent to |
| `maxTokenRetryDelay(duration)` | optional | The longest wait between token requests after failures, 5 minutes by default |

Settings that don't fit the grant are refused, not ignored. For example: a `subject` with client credentials, or both
a secret and a signing key authenticating the client.

## Grants and client authentication

### Grants

| Grant | When | What you set |
| --- | --- | --- |
| Client credentials (default) | Server to server: the app acts as itself | `clientId` and a credential |
| JWT bearer (RFC 7523) | The app acts as a user and proves it with a signed assertion (DocuSign, Salesforce, Oracle) | `grant(Grant.JWT_BEARER)`, `signingKey`, `subject`, `assertionAudience` |
| Refresh token | A user consented once and the app keeps their refresh token | `grant(Grant.REFRESH_TOKEN)`, `refreshToken`, `subject` |

The `subject` is the user: the assertion's `sub` for JWT bearer (a DocuSign user ID, a Salesforce username), and the
user the refresh token belongs to for the refresh grant. It's part of the cache key, so one user never gets another
user's token. With client credentials there is no user: one token serves the whole tenant.

```java
ClientInfo onBehalf = ClientInfo.forTenant("crm", tenantCode)
        .tokenUrl("https://auth.example.com/oauth2/token")
        .grant(Grant.REFRESH_TOKEN)
        .clientId(clientId)
        .clientSecret(clientSecret)
        .refreshToken(storedRefreshToken)
        .subject(userId)                        // required: whose refresh token this is; never sent
        .build();
```

A server that hands out a new refresh token with every refresh, as Jira's 3LO apps do, isn't supported yet: the new
refresh token isn't handed back to you.

### Client authentication

There is no setting for the method. It follows from what you set, in this order:

| You set | The library authenticates with |
| --- | --- |
| A `signingKey`, and the grant isn't JWT bearer | `private_key_jwt`: a signed client assertion |
| A `clientSecret` | An HTTP Basic header, or the form body with `clientSecretInBody(true)` |
| Only a `clientCertificate` | Mutual TLS (RFC 8705), with `client_id` in the form |
| Nothing | `client_id` alone, or nothing at all with JWT bearer |

With the JWT bearer grant, the signing key signs the grant's assertion, so a secret, if set, authenticates the
client. A client certificate, when set, is presented in every TLS handshake, on token requests and on API calls, so
certificate-bound tokens work.

### Keys and certificates

`ClientKey` reads keys the way vendors hand them out:

```java
ClientKey fromPem   = ClientKey.fromPem(privateKeyPem);                      // PKCS#8, PKCS#1 or SEC1
ClientKey withCert  = ClientKey.fromPem(privateKeyPem, certificateChainPem); // adds the certificate
ClientKey fromStore = ClientKey.fromKeyStore(pkcs12, password);              // its one key entry, or name an alias
ClientKey withKid   = ClientKey.fromPem(privateKeyPem).withKeyId("kid-1");   // a kid in the JWT header
```

- **RSA keys** (2048 bits or more) sign RS256 by default. `signingAlgorithm("PS256")` signs with RSASSA-PSS instead,
  which Entra ID recommends for certificate credentials.
- **EC keys** (P-256, P-384, P-521) sign ES256, ES384 or ES512, by curve.
- **A certificate on the key** adds its `x5t#S256` and `x5t` thumbprints to the assertion header. Entra ID and Oracle
  Identity use them to find the key.
- **Every assertion** lives 60 seconds and has a new `jti`, so a retry never reuses one.

## Making calls

### The shortcuts

```java
ServiceResponse list    = service.get(url);
ServiceResponse created = service.post(url, json);
ServiceResponse updated = service.put(url, json);
ServiceResponse patched = service.patch(url, json);          // Java 11 or later
ServiceResponse removed = service.delete(url);
```

The URL is a full `https://` URL. A string body goes as UTF-8 JSON (`Content-Type: application/json; charset=UTF-8`).
Plain `http://` is refused before any token is fetched.

### Anything else: `ServiceRequest`

```java
ServiceResponse custom = service.request(ServiceRequest.put(url, xml)
        .contentType("application/xml")
        .header("Accept", "application/json")
        .scopes("items.write")                    // scopes for this call's token
        .timeout(Duration.ofMinutes(5))           // this call's whole time limit
        .retryOnFailure());                       // resend on 5xx too: only for idempotent calls

ServiceResponse pdf = service.request(ServiceRequest.get(documentUrl).header("Accept", "application/pdf"));
byte[] bytes = pdf.getBodyBytes();
```

`ServiceRequest` has `get`, `head`, `post`, `put`, `patch`, `delete`, and `of(method, url, payload)` for OPTIONS.
`body(byte[])` sends bytes as `application/octet-stream` unless you set a content type. Any valid header is allowed,
except `Authorization` and the ones Java sets itself (`Host`, `Content-Length`, `Connection`, ...).

### Calls with your own token

When you already have a token, for example one a user's browser session passed on, pass it in:

```java
ServiceResponse mine  = service.get(userToken, url);
ServiceResponse other = service.request(ServiceRequest.post(url, json).token(userToken));
```

It's sent as `Bearer` as it is. It isn't cached or renewed, a 401 comes back to you, and nothing of the `ClientInfo`
applies: no client certificate and no allowed-host check. These calls don't need `initialize`.

### The token itself

`service.token()` returns the cached `AccessToken`, for response fields you need, such as Salesforce's
`instance_url`:

```java
AccessToken token = service.token();
String instanceUrl = (String) token.getField("instance_url");
Instant expiresAt = token.getExpiresAt();      // null when the server didn't say
```

## Answers and errors

### What comes back

Every HTTP answer comes back as a `ServiceResponse`, whatever its status:

| Method | Gives |
| --- | --- |
| `getStatus()`, `isSuccessful()` | The status code, and whether it's 2xx |
| `getHeader(name)`, `getHeaders()` | Response headers |
| `getBody()` | The body as text, decoded by the Content-Type charset |
| `getBodyBytes()` | The body as bytes, for PDFs and other binary answers |

Bodies up to 16 MB are read. A larger one fails the call, unless the builder sets another limit.

### What throws

| Exception | When |
| --- | --- |
| `OAuthServiceException` (unchecked) | No usable token: the token server refused, the answer wasn't a token, the connection or TLS failed. Or a call got no answer: connection, TLS, timeout, a body over the size limit |
| `IllegalArgumentException` | A bad `ClientInfo` or request: a non-https URL, a refused header, a body on GET, PATCH on Java 8, a host outside `allowedHost` |
| `IllegalStateException` | A call needs the library's token but `initialize` wasn't called, or the client is closed |

`OAuthServiceException` carries the OAuth error the token server sent:

```java
try {
    service.post(url, json);
} catch (OAuthServiceException e) {
    String error = e.getError();               // e.g. "invalid_client", "consent_required"; null if none
    String description = e.getErrorDescription();
    int status = e.getHttpStatus();            // -1 when there was no answer
    log.warning("Call failed: " + e.getMessage());
}
```

Messages never contain secrets, tokens or assertions. A URL's query is hidden, and credentials a server echoes back
are replaced by `****`.

### When the service answers 401

When a service answers 401 to the library's token, the library renews the token once and sends the call once more,
within the same time limit. It does this only if the token is at least 60 seconds old. A token that was just issued
and is turned away points to a permission or audience problem, and renewing it every time would use up a vendor's
cap on token requests. With your own token, the 401 comes back to you.

## Tokens and the cache

- **The key:** service, tenant (or global), user and scope set. The same scopes in another order share a token.
- **Shared JVM-wide:** tokens are cached per class loader, so they outlive `close()`, and every
  `OAuthServiceClient` with the same `ClientInfo` uses them. One instance is thread-safe.
- **Renewed early:** about 5 minutes before the token expires, or at half its lifetime for tokens under 10 minutes.
  Only one thread sends the token request. Other threads keep using the current token, or wait for the new one.
- **Expiry:** taken from the JWT's `exp` claim when the token is a JWT, otherwise from `expires_in`. A token with
  neither, such as Salesforce's, is kept until the service answers 401.
- **Settings must match:** a cached token is reused only while the settings that shape it are unchanged (token URL,
  grant, client ID, subject, audience, claims, scopes, parameters, client certificate, allowed hosts). A rotated
  secret, key or refresh token keeps it.
- **After a failure:** no other token request is sent for that key for 5 seconds, doubled with each further failure
  in a row, up to `maxTokenRetryDelay` (5 minutes by default). A 429 or 503 with `Retry-After` makes the wait at
  least that long. Meanwhile, calls get the current token while it's still valid, and otherwise fail at once with
  the last failure's details. A changed secret, key or setting is tried at once. This keeps a broken configuration
  from using up a vendor's cap on token requests. For Vertex, which allows 10 token requests per 8 hours, set
  `maxTokenRetryDelay(Duration.ofHours(1))`.

## Timeouts, retries and limits

### Client settings

```java
OAuthServiceClient service = OAuthServiceClient.builder()
        .connectTimeout(Duration.ofSeconds(10))   // the defaults
        .readTimeout(Duration.ofSeconds(30))
        .callTimeout(Duration.ofSeconds(60))      // a whole call: attempts, pauses, the resend after a 401
        .retries(2)                               // 0 to 10
        .maxResponseBytes(16 * 1024 * 1024)
        .build();
```

The timeouts also apply to the instance's token requests. Clients built with the same settings share their HTTP
plumbing.

### When a call is resent

| What happened | By default | With `retryOnFailure()` |
| --- | --- | --- |
| Connection refused, host not found, connect timeout | Resent, after 500 ms, then 1 s | Resent |
| 429 or 503 with `Retry-After` of at most 30 s | Resent after that pause | Resent after that pause |
| 429 or 503 without `Retry-After` | Returned | Resent |
| 500, 502, 504 | Returned | Resent |
| Connection lost after sending | Thrown | Resent |
| 401 with the library's token | Token renewed, call sent once more | The same |

Use `retryOnFailure()` only for calls that are safe to repeat: with it, a POST may be carried out twice. A read
timeout is never resent, since the service may still be working on the call. Token requests are resent only when the
server certainly didn't process them. Redirects are never followed, so the token never goes to another host.

### Calls per host

At most 32 calls are in flight to one host at once in the JVM, shared by every client and tenant. Further calls wait
their turn, first come, first served, and fail as not sent if no slot comes free before their time limit.

```java
OAuthServiceClient.setMaxRequestsPerHost(64);     // JVM-wide, takes effect at once
```

The limit is per JVM: four instances of your app send up to four times the limit, so for a vendor that limits calls
per source, divide its limit by your instance count. Java keeps 5 idle connections per host by default. With a higher
limit, raise `-Dhttp.maxConnections` too, or more calls will open new connections.

### Connections

Connections are kept alive and reused per host and client certificate, so most calls need no new TCP connection or
TLS handshake. A token request always gets a connection of its own. `-Dhttp.keepAlive=false` turns reuse off for the
whole JVM.

## Security

- **Set `allowedHost(...)`.** List the hosts each token may go to (`api.example.com`, or `*.my.salesforce.com` for
  any host below that domain). A call to any other host is refused before a token is fetched. Without the list,
  every https host is allowed. It matters most when URLs come from responses, such as Salesforce's `instance_url`, a
  Graph next link or DocuSign's `base_uri`. Keep wildcards narrow: `*.azurewebsites.net` would let anyone with a site
  there receive your token.
- **Build `ClientInfo` from your own configuration, never from tenant input.** A tenant that could set the token URL
  and audience could collect an assertion signed with your key.
- **One application per class loader.** Code in the same class loader that builds a matching `ClientInfo` gets the
  cached token. Don't put the jar in a server's shared library folder used by applications that don't trust each
  other.
- **TLS:** the library uses its own TLS context with the JVM's trust store and checks host names itself. Settings
  other code makes JVM-wide, such as a trust-all socket factory or `javax.net.ssl.keyStore`, don't apply.
- **Cookies:** don't install a JVM-wide `CookieHandler` in a multi-tenant app. Java would share cookies across all
  calls, so one tenant's cookies could go out with another's calls. The library logs a warning once when it finds
  one.
- **Logging:** the library logs through `java.util.logging`, under `io.primelogiclab.oauthclient`: failed token
  requests at WARNING, resent calls at FINE. Logs never contain secrets, tokens or assertions.

## Service by service

Each `ClientInfo` below is a starting point. The vendor's own pages are linked for the setup in its console. The
vendor details were checked against their public docs in November 2026.

| Service | Grant | Client authentication | Watch out for |
| --- | --- | --- | --- |
| DocuSign eSignature | JWT bearer | none: the assertion is the proof | scopes go in the assertion; `aud` is a bare host; one-time consent |
| Salesforce | JWT bearer | none | no `expires_in`; API calls go to `instance_url`; no scopes in the request |
| Microsoft Entra ID | client credentials | secret, or a certificate via `private_key_jwt` | scope is `{resource}/.default`; PS256 recommended |
| Okta | client credentials | secret or `private_key_jwt` | turn off "Require DPoP" for the app |
| Auth0 | client credentials | secret or `private_key_jwt` | `audience` (the API identifier) as a token parameter |
| Jira Cloud | client credentials (service account) | secret in the form body | API calls through `api.atlassian.com/ex/jira/{cloudId}` |
| Vertex Payroll Tax | client credentials | secret | `audience` parameter; 10 token requests per 8 hours |
| Oracle Integration (OIC) | JWT bearer, or client credentials | secret, or `private_key_jwt` | `x5t` or `kid` in the assertion; scope names the OIC host |

### DocuSign eSignature

One integration key, with a user per tenant who gave consent once. The app acts as that user.

```java
ClientInfo docusign = ClientInfo.forTenant("docusign", tenantCode)
        .tokenUrl("https://account-d.docusign.com/oauth/token")     // account.docusign.com in production
        .grant(Grant.JWT_BEARER)
        .clientId(integrationKey)
        .signingKey(ClientKey.fromPem(rsaPrivateKeyPem))            // DocuSign's PKCS#1 PEM is fine
        .subject(userId)                                            // the user's ID (a GUID)
        .assertionAudience("account-d.docusign.com")                // a bare host, no https://
        .assertionClaim("scope", "signature impersonation")         // DocuSign wants the scopes in the assertion
        .allowedHost("account-d.docusign.com", "*.docusign.net")
        .build();

try (OAuthServiceClient service = new OAuthServiceClient()) {
    service.initialize(docusign);
    // once per account, then keep it: the host its API is on (accounts[].base_uri)
    ServiceResponse userinfo = service.get("https://account-d.docusign.com/oauth/userinfo");
    String baseUri = readBaseUri(userinfo.getBody());               // with your JSON library
    ServiceResponse envelope = service.post(baseUri + "/restapi/v2.1/accounts/" + accountId + "/envelopes",
            envelopeJson);
}
```

- Until consent is given, the token request fails with an `OAuthServiceException` whose `getError()` is
  `consent_required`.
- A token lasts an hour, and the library signs a new assertion for the next one. There's no refresh token.
- Sources: [JWT get token](https://developers.docusign.com/platform/auth/jwt-get-token/),
  [userinfo](https://developers.docusign.com/platform/auth/reference/user-info/),
  [scopes](https://developers.docusign.com/platform/auth/reference/scopes/).

### Salesforce

One external client app for all tenants. The certificate for your key is uploaded to the app, and the integration
user is pre-authorized through a profile or permission set.

```java
ClientInfo salesforce = ClientInfo.global("salesforce")
        .tokenUrl("https://login.salesforce.com/services/oauth2/token")   // test.salesforce.com for a sandbox
        .grant(Grant.JWT_BEARER)
        .clientId(consumerKey)
        .signingKey(ClientKey.fromPem(privateKeyPem))
        .subject("integration@example.com")                               // the pre-authorized user
        .assertionAudience("https://login.salesforce.com")                // a full URL here
        .allowedHost("*.my.salesforce.com")                               // instance_url, sandboxes too
        .build();

try (OAuthServiceClient service = new OAuthServiceClient()) {
    service.initialize(salesforce);
    String api = service.token().getField("instance_url") + "/services/data/v62.0";
    ServiceResponse accounts = service.get(api + "/query?q=" + URLEncoder.encode("SELECT Id, Name FROM Account", "UTF-8"));
    ServiceResponse updated = service.patch(api + "/sobjects/Account/" + accountId, "{\"Phone\":\"555-0100\"}");
}
```

- Salesforce sends no `expires_in`, so the token is kept until Salesforce answers 401. The library then renews it
  and sends the call again.
- Record updates use PATCH, which needs Java 11 or later.
- Sources: [JWT bearer flow](https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_jwt_flow.htm&type=5),
  [OAuth endpoints](https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_endpoints.htm&type=5).

### Microsoft Entra ID (Microsoft Graph and your own APIs)

An app registration with a certificate credential. The library signs a client assertion with the certificate's key.

```java
ClientInfo graph = ClientInfo.global("graph")
        .tokenUrl("https://login.microsoftonline.com/" + directoryId + "/oauth2/v2.0/token")
        .clientId(applicationId)
        .signingKey(ClientKey.fromKeyStore(pkcs12, password))   // key and certificate: x5t#S256 in the header
        .signingAlgorithm("PS256")                              // Entra ID's recommendation
        .scope("https://graph.microsoft.com/.default")
        .allowedHost("graph.microsoft.com")
        .build();
```

- With a secret instead, drop `signingKey` and `signingAlgorithm` and add `.clientSecret(secret)`.
- `issuer("https://login.microsoftonline.com/" + directoryId + "/v2.0")` can replace `tokenUrl`.
- The scope is always `{resource}/.default`: the permissions themselves are granted in the app registration.
- Sources: [client credentials flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow),
  [certificate credentials](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials).

### Okta

An API services app, with a public key registered for `private_key_jwt`. Okta's own APIs need that method.

```java
ClientInfo okta = ClientInfo.forTenant("okta", tenantCode)
        .tokenUrl("https://acme.okta.com/oauth2/default/v1/token")   // or /oauth2/v1/token for the org server
        .clientId(clientId)
        .signingKey(ClientKey.fromPem(privateKeyPem).withKeyId("kid-1"))
        .scope("custom.read")
        .build();
```

- Okta turns on "Require DPoP" by default for new service apps. The library doesn't do DPoP, so turn it off in the
  app's settings.
- Okta accepts each assertion's `jti` once. The library makes a new one for every request.
- Sources: [service app guide](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/),
  [client authentication](https://developer.okta.com/docs/api/openapi/okta-oauth/guides/client-auth/),
  [DPoP](https://developer.okta.com/docs/guides/dpop/oktaresourceserver/main/).

### Auth0

A machine-to-machine application authorized for your API.

```java
ClientInfo auth0 = ClientInfo.forTenant("auth0", tenantCode)
        .tokenUrl("https://acme.auth0.com/oauth/token")         // or your custom domain
        .clientId(clientId)
        .clientSecret(clientSecret)
        .tokenParameter("audience", "https://api.example.com")  // the API identifier
        .build();
```

- With `private_key_jwt`, use `signingKey` instead of the secret and set
  `.assertionAudience("https://acme.auth0.com/")`: the tenant URL with its trailing slash.
- Sources: [client credentials flow](https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-credentials-flow/call-your-api-using-the-client-credentials-flow),
  [Private Key JWT](https://auth0.com/docs/get-started/authentication-and-authorization-flow/authenticate-with-private-key-jwt).

### Jira Cloud

A service account with an OAuth 2.0 credential. Its scopes are fixed when the admin creates the credential.

```java
ClientInfo jira = ClientInfo.forTenant("jira", tenantCode)
        .tokenUrl("https://auth.atlassian.com/oauth/token")
        .clientId(clientId)
        .clientSecret(clientSecret)
        .clientSecretInBody(true)                    // Atlassian wants the secret in the form
        .attribute("cloudId", cloudId)
        .allowedHost("api.atlassian.com")
        .build();

String issue = "https://api.atlassian.com/ex/jira/" + jira.getAttribute("cloudId") + "/rest/api/3/issue/PROJ-1";
```

- A token lasts 60 minutes, and there's no refresh token. No scope goes in the request.
- 3LO apps that act for a user rotate their refresh token on every use, which the library doesn't support yet.
- Sources: [service account credentials](https://support.atlassian.com/user-management/docs/create-oauth-2-0-credential-for-service-accounts/),
  [cloud ID](https://support.atlassian.com/jira/kb/retrieve-my-atlassian-sites-cloud-id/).

### Vertex Payroll Tax

```java
ClientInfo vertex = ClientInfo.forTenant("vertex", tenantCode)
        .tokenUrl("https://auth.vertexcloud.com/oauth/token")
        .clientId(clientId)
        .clientSecret(clientSecret)
        .tokenParameter("audience", "verx://migration-api")
        .scope("payroll-calculation")                // the -test form for the test environment
        .maxTokenRetryDelay(Duration.ofHours(1))     // Vertex allows 10 token requests per 8 hours
        .build();
```

- The cache shares one token across your app, which is what Vertex's cap needs. Run as few instances against one
  credential as you can, since each JVM has its own cache.
- Sources: [access token](https://developer.vertexinc.com/payroll/docs/access-token).

### Oracle Integration (OIC)

A confidential application in the identity domain, activated, with the ServiceInvoker role on the OIC instance. To
call integrations as a user, use the JWT bearer grant with a user assertion. The client authenticates with its
secret.

```java
ClientInfo oic = ClientInfo.forTenant("oic", tenantCode)
        .tokenUrl("https://idcs-abc.identity.oraclecloud.com/oauth2/v1/token")
        .grant(Grant.JWT_BEARER)
        .clientId(clientId)
        .clientSecret(clientSecret)
        .signingKey(ClientKey.fromPem(privateKeyPem, certificatePem))     // x5t from the certificate
        .subject("integration.user")
        .assertionAudience("https://idcs-abc.identity.oraclecloud.com")
        .scope("https://abc.integration.ocp.oraclecloud.com:443urn:opc:resource:consumer::all")
        .build();
```

- For calls as the app itself, use client credentials with the secret: drop `grant`, `signingKey`, `subject` and
  `assertionAudience`.
- Sources: [invoking OIC integrations](https://docs.oracle.com/en/cloud/paas/application-integration/rest-adapter/authenticate-requests-invoking-oic-integration-flows.html),
  [client assertion](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/ClientAssertion.htm),
  [confidential application](https://docs.oracle.com/en-us/iaas/Content/Identity/applications/add-confidential-application.htm).

### Mutual TLS

For a service where the client certificate is the credential:

```java
ClientInfo bank = ClientInfo.global("bank")
        .tokenUrl("https://auth.example.com/token")
        .clientId(clientId)
        .clientCertificate(ClientKey.fromPem(privateKeyPem, certificateChainPem))
        .build();
```

The certificate is also presented on API calls, so certificate-bound tokens (RFC 8705) work. Connections made with
one tenant's certificate are never reused for another tenant's calls.

## Testing your app

- **Wrap the calls.** Put your service calls behind your own interface, and use a fake of it in unit tests.
  `OAuthServiceClient` and the other classes are final, so they can't be subclassed.
- **Integration tests need https.** The library calls only `https://` URLs, even on `localhost`, and trusts the JVM's
  trust store. A local OAuth server, such as Keycloak in a container, needs a certificate your test JVM trusts. Point
  `javax.net.ssl.trustStore` at a trust store with your test CA.
- **Watch the cache.** Tokens are cached for the whole JVM, so tests that share a `ClientInfo` share its token. Give
  each test its own service name or tenant when a test needs a fresh token request.

## Versions

| Version | Java 21+ | Java 8 to 20 | Published to |
| --- | --- | --- | --- |
| 1.1.0 | `1.1.0` | `1.1.0-jdk8` | [repo.primelogiclab.io](https://repo.primelogiclab.io/#/releases/io/primelogiclab/oauth-service-client) |
| 1.0.0 | `1.0.0` | `1.0.0-jdk8` | [Maven Central](https://central.sonatype.com/artifact/io.primelogiclab/oauth-service-client/1.0.0) |

1.1.0 added metadata discovery (`issuer`, `metadataUrl`), PS256 signing, the wait after failed token requests,
connection reuse and the settable per-host limit. Versions follow Semantic Versioning: from 1.0.0 on, a change that
breaks callers only comes with a new major version. The changelog lists each version's changes and known
limitations:

- no DPoP;
- no rotating refresh tokens;
- tokens with no expiry are kept until a 401;
- PATCH needs Java 11.

## References

**oauth-service-client**

- [oauth-service-client on GitHub](https://github.com/primelogiclabio/oauth-service-client): the README, source and
  issues. This guide is there as [docs/guide.md](https://github.com/primelogiclabio/oauth-service-client/blob/main/docs/guide.md).
- [How the library works](https://github.com/primelogiclabio/oauth-service-client/blob/main/docs/library-overview.md):
  the token cache, retries and errors in depth.
- [Example services](https://github.com/primelogiclabio/oauth-service-client/blob/main/docs/services.md): what each
  vendor needs, with sources.
- [Changelog](https://github.com/primelogiclabio/oauth-service-client/blob/main/CHANGELOG.md): each version's changes
  and known limitations.
- [oauth-service-client on repo.primelogiclab.io](https://repo.primelogiclab.io/#/releases/io/primelogiclab/oauth-service-client):
  both flavors' jars, sources, javadoc and signatures, readable without signing in. Builds use the repository root,
  `https://repo.primelogiclab.io/releases`.

**Standards**

- [RFC 6749: OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749): client credentials, refresh tokens, client
  passwords.
- [RFC 7523: JWT bearer grant and client authentication](https://www.rfc-editor.org/rfc/rfc7523).
- [RFC 8705: mutual TLS and certificate-bound tokens](https://www.rfc-editor.org/rfc/rfc8705).
- [RFC 8414: authorization server metadata](https://www.rfc-editor.org/rfc/rfc8414) and
  [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html).

**Vendor documentation**

- DocuSign: [JWT get token](https://developers.docusign.com/platform/auth/jwt-get-token/),
  [userinfo](https://developers.docusign.com/platform/auth/reference/user-info/),
  [scopes](https://developers.docusign.com/platform/auth/reference/scopes/).
- Salesforce: [JWT bearer flow](https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_jwt_flow.htm&type=5),
  [OAuth endpoints](https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_endpoints.htm&type=5).
- Microsoft Entra ID: [client credentials flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow),
  [certificate credentials](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials).
- Okta: [service app guide](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/),
  [client authentication](https://developer.okta.com/docs/api/openapi/okta-oauth/guides/client-auth/),
  [DPoP](https://developer.okta.com/docs/guides/dpop/oktaresourceserver/main/).
- Auth0: [client credentials flow](https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-credentials-flow/call-your-api-using-the-client-credentials-flow),
  [Private Key JWT](https://auth0.com/docs/get-started/authentication-and-authorization-flow/authenticate-with-private-key-jwt).
- Atlassian: [service account credentials](https://support.atlassian.com/user-management/docs/create-oauth-2-0-credential-for-service-accounts/),
  [cloud ID](https://support.atlassian.com/jira/kb/retrieve-my-atlassian-sites-cloud-id/).
- Vertex: [access token](https://developer.vertexinc.com/payroll/docs/access-token).
- Oracle: [invoking OIC integrations](https://docs.oracle.com/en/cloud/paas/application-integration/rest-adapter/authenticate-requests-invoking-oic-integration-flows.html),
  [client assertion](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/ClientAssertion.htm),
  [confidential application](https://docs.oracle.com/en-us/iaas/Content/Identity/applications/add-confidential-application.htm).

**Libraries**

- [Caffeine](https://github.com/ben-manes/caffeine), the cache library oauth-service-client builds on. Its jars on
  Maven Central: [3.3.1](https://central.sonatype.com/artifact/com.github.ben-manes.caffeine/caffeine/3.3.1) for
  `1.1.0`, [2.9.3](https://central.sonatype.com/artifact/com.github.ben-manes.caffeine/caffeine/2.9.3) for
  `1.1.0-jdk8`.
- [JSpecify](https://jspecify.dev/), the [Checker Framework](https://checkerframework.org/) and
  [Error Prone](https://errorprone.info/): the annotation libraries Caffeine brings along.
- [Maven Central](https://central.sonatype.com/): where Caffeine and the annotation libraries are published.
