# Authika Java backend SDK

This Java 17+ library checks sign-ins of one Authika realm. It uses Nimbus
JOSE + JWT. Spring Boot is optional. It is a pre-release without a human
security review, so do not use it for real identities yet.

## Install locally

Run `mvn clean install` in this directory. The command runs contract checks
and installs the snapshot and its dependency metadata into your local Maven
repository. Add the following dependency to your application's POM.

```xml
<dependency>
  <groupId>io.authika</groupId>
  <artifactId>authika-java</artifactId>
  <version>0.1.0-SNAPSHOT</version>
</dependency>
```

## Sign in

```java
import io.authika.Client;

// Once per realm, for example as a singleton bean. Use trusted configuration.
var client = new Client("https://login.example.com/realms/demo", "web");
var signIn = client.signIn("https://app.example.com/callback");

// Login route: remember the handle for this browser and redirect to the URL.
var started = signIn.start();

// Callback route: pass the handle and the raw query of the request.
var session = signIn.finish(handle, request.getQueryString());
System.out.println(session.identity().issuer() + " " + session.identity().subject());

String accessToken = session.refresh();
session.signOut();
```

- Keep the handle in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie or in the server-side
  session. It ties the callback to the browser that started it.
- `finish` uses up the sign-in, even when it fails. Start again after any error.
- A failed refresh ends the session, because the issuer may already have used up
  the token. Simultaneous calls share one request.
- Save the session on the server after every refresh and protect it like a
  password. Only one process may refresh it at a time.
- Sign-out ends local access at once. `Login.Unavailable` then means that the issuer
  did not confirm it.
- `signIn(redirectUri, clientSecret, scope, store)` takes a shared store with an
  atomic `take` when several processes run. The default `MemoryStore` keeps up to
  10000 pending sign-ins for ten minutes.
- The client secret is null for a public client. The scope starts with `openid`,
  the default.

## Check tokens yourself

Use this when other code handles the redirect and the code exchange.

```java
import io.authika.Client;
import io.authika.Identity;
import io.authika.Login;

// Once per realm, for example as a singleton bean. Use trusted configuration.
Client client = new Client("https://login.example.com/realms/demo", "web");

// At authorization start, bind this object to the pending browser transaction.
Login pending = client.login(expectedNonce);

// In the callback, after checking state and exchanging the code with PKCE.
Identity identity = pending.verify(idToken, accessToken);
```

Use both `identity.issuer()` and `identity.subject()` for the account key. The
call checks the ID token first. Only then does it send the access token to the
issuer and require the same person. `client.userInfo(accessToken)` checks again
later that the session is alive.

- `Login.Rejected` means that the sign-in is invalid, `Login.Unavailable` that
  the issuer gave no usable answer. Start a new authorization after either.
- Generate a fresh unpredictable nonce per transaction and keep one `Login` per
  transaction in a server-side store. Concurrent handlers must share its one-use
  guard. Never register a singleton `Login` bean.
- Calls block, so use a worker thread with WebFlux.
- Never log tokens, keys, nonces or callback bodies.

Two optional constructor arguments follow the audience: a `Duration` that limits
each whole request, three seconds by default and at most ten, and trusted JWKS
JSON with one to three keys, which replaces the lookup at the issuer.

The issuer needs HTTPS. HTTP works only on `127.0.0.1` and `[::1]`. Its
endpoints come from the discovery document. They are read once and must lie
below the issuer. Requests use no redirects or proxies.

ID tokens need RS256, the exact issuer, a sole audience, the nonce, a subject and
a lifetime of at most 300 seconds. Issue times up to 60 seconds ahead are
accepted, because clocks differ. The shared rules are in the
[SDK contract](https://github.com/authika-io/authika/blob/main/docs/sdk-contract.md).

Keys are cached for 60 seconds. Lookups start at most every five seconds, also
for unknown key IDs, and concurrent callers share one. All keys of a rotation
are accepted. An outage leaves unexpired keys usable, and an empty or malformed
key set clears the cache at once, so sign-in fails closed. A revoked key can stay
trusted for up to 60 seconds when nothing triggers a lookup.

`Client.demo` accepts only the two
[synthetic issuers](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
on port 8081 with their web clients.

The snapshot changed: `verify` returned only the subject before, and `Client`
replaces `KeyCache`, the public `Login` constructors and Spring's `LoginFactory`.

## Machine clients

A service without a person gets its own access tokens, and an API checks the
tokens of its callers. In both cases the audience is the client ID of your own
service. So far only the
[synthetic issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
offers this, not the sign-in service.

```java
var tokens = new Client(issuer, "east-service").serviceTokens(clientSecret, "demo.read");
String accessToken = tokens.get();

var inspector = new Client(issuer, "east-inspector").inspector(apiSecret);
var caller = inspector.authorize(request.getHeader("Authorization"), "demo.read");
System.out.println(caller.clientId());
```

- `get` keeps the token until 30 seconds before it expires, or half of a
  shorter life. Simultaneous calls share one request. An outage leaves an unexpired token usable, and a
  failed request is repeated after five seconds at the earliest.
- `authorize` checks the `Authorization` header and one scope. `inspect` only
  returns what the issuer says about a token: active, client ID and scopes.
- `Login.Rejected` means that the token or scope is missing. `Login.Unavailable` means that
  the issuer gave no clear answer, so grant nothing. Refused credentials of the
  API itself also count as unavailable.
- Inspections are never cached, so a revocation counts at once.

## Spring Boot auto-configuration

The library configures itself in a Spring Boot application when an issuer or a
demo realm is set. Nothing is registered without it. CI covers Spring Boot 4.2.

```properties
authika.issuer=https://login.example.com/realms/demo
authika.audience=web
# Optional limit per request
authika.timeout=3s
```

```properties
# Local demo instead of issuer and audience
authika.realm=east
# Optional: enables the Admin bean. Never commit the credential.
authika.admin-credential=${AUTHIKA_ADMIN_CREDENTIAL}
authika.retry-delay=100ms
```

- Inject `io.authika.Client` and use it as above. It is one bean per
  application, so all logins share lookups. Your own `Client` or `Admin` bean
  replaces the default.
- Keep each `Login` in your server-side store with its pending transaction. It
  cannot be serialized into a distributed session.
- Invalid settings, a malformed credential or a credential of another realm stop
  startup. The error does not repeat the credential.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```java
import io.authika.Admin;

var users = new Admin("east", credential).users();
var user = users.create("alice", "demo");
users.disable("alice", user.version());
for (var entry : users.all()) {
    System.out.println(entry.id());
}
```

- Use the narrowest credential. `east-view` can only read. The platform
  operator and credentials of other realms are refused before any request.
- Pages hold up to 100 records in ID order. A page that does not advance is
  rejected, so iteration always ends.
- Reads and listings are tried at most three times with a short backoff.
  Writes are sent once. After `unavailable` a write may
  have been applied, so read the record before trying again.
- `all()` loads pages only when needed, so you can stop early. A failed page
  throws `Admin.UncheckedFailure` with the same code. `each` throws
  `Admin.Failure`.
- `new Admin(realm, credential, timeout, retryDelay)` changes the limits of three
  seconds per request and 100 ms before the second attempt.
- `Admin.Failure.code()` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.

Endpoint, limits and error codes come from the generated `AdminContract`, which
also exposes the version of the specification. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Verification

Run `mvn test` for generated-key tests covering rollover and retirement,
wrong audience, issuer and nonce, invalid time windows, tampering, malformed
input, UserInfo mismatch, simulated outage and concurrent replay. The checks
also start Spring Boot applications against fixture servers on loopback ports
8081 and 8082, which must be free.
The test-only io.authika.LiveAdmin exercises a running administration example.
`io.authika.Cases` runs the cases that all backend SDKs share, and
`io.authika.FlowRunner` whole sign-ins.
The io.authika.Live adapter accepts one synthetic SDK harness JSON
object on stdin. After `mvn test` on Linux or macOS run it with the following
classpath and pipe the fixture directly from the trusted harness.

```sh
java -cp "target/classes:target/test-classes:$HOME/.m2/repository/com/nimbusds/nimbus-jose-jwt/10.11.1/nimbus-jose-jwt-10.11.1.jar" io.authika.Live
```

A Spring Security filter is not included. Human security review is
required before production use.
