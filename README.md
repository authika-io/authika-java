# Authika Java backend SDK

This Java 17+ library verifies one synthetic sign-in against the
[Authika loopback issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md).
It uses Nimbus JOSE + JWT. Spring Boot is optional. Anyone with local
access can obtain a demo identity. Use isolated synthetic environments only.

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

## Use with Java

```java
import io.authika.KeyCache;
import io.authika.Login;

// Once per realm, for example as a singleton bean.
KeyCache eastKeys = new KeyCache("http://127.0.0.1:8081/east");

// At authorization start, bind this object to the pending browser transaction.
Login pending = new Login("http://127.0.0.1:8081/east", "east-web",
                          expectedNonce, eastKeys);

// In the callback, after checking state and exchanging the code with PKCE.
String subject = pending.verify(idToken, accessToken);
```

In a Spring MVC callback, consume the pending transaction from a server-side
store using the session binding and state. Maintain one Login instance per
transaction. Concurrent handlers must share its one-use guard. Never register
a singleton Login bean. Handle Login.Rejected as a failed login and
Login.Unavailable as an upstream failure. Restart authorization after either
failure. Verification performs blocking I/O, so use a worker thread with
WebFlux. Keep issuer and subject together when identifying users.

Only east/east-web and west/west-web on 127.0.0.1 port 8081 are supported.
Generate a fresh unpredictable nonce per transaction.

Keys are cached for 60 seconds. Lookups start at most every five
seconds, also for unknown key IDs, and concurrent callers share one. Both keys
of a rotation are accepted. An outage leaves unexpired keys usable, and an
empty or malformed key set clears the cache at once, so sign-in fails closed.
A revoked key can stay trusted for up to 60 seconds when nothing triggers a
lookup.

Pass trusted JWKS JSON with one or two keys instead of the cache to pin them.
Such logins keep their snapshot, so discard them during emergency revocation.

The client checks the RS256 signature, key ID, issuer, sole audience, nonce,
subject, issue time and expiry. It sends the opaque access token only to
the selected realm's UserInfo endpoint and checks for the same subject.
Connection and read timeouts are three seconds each. No redirects are followed.
Never log tokens, keys, nonces or callback bodies. The caller owns code
exchange, durable replay protection across replicas and session management.
Production issuers and a Spring Security filter are outside
this demo. Require human security review before expanding its scope.

## Spring Boot auto-configuration

The library configures itself in a Spring Boot application when a realm is set.
Nothing is registered without it. CI covers Spring Boot 4.2.

```properties
authika.realm=east
# Optional: enables the Admin bean. Never commit the credential.
authika.admin-credential=${AUTHIKA_ADMIN_CREDENTIAL}
```

```java
// Inject io.authika.spring.LoginFactory. Then, at authorization start:
Login pending = logins.begin(expectedNonce);

// In the callback, after checking state and exchanging the code with PKCE:
String subject = pending.verify(idToken, accessToken);
```

- Keep each `Login` in your server-side store with its pending transaction.
  It accepts one attempt, also under concurrent callbacks, and it cannot be
  serialized into a distributed session.
- `KeyCache` is one bean per application, so all logins share lookups. Your
  own `KeyCache`, `LoginFactory` or `Admin` bean replaces the default.
- An unknown realm, a malformed credential or a credential of another realm
  stops startup. The error does not repeat the credential.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```java
import io.authika.Admin;

var users = new Admin("east", credential).users();
var user = users.create("alice", "demo");
users.disable("alice", user.version());
users.each(100, entry -> System.out.println(entry.id()));
```

- Use the narrowest credential. `east-view` can only read. The platform
  operator and credentials of other realms are refused before any request.
- Pages hold up to 100 records in ID order. A page that does not advance is
  rejected, so iteration always ends.
- Reads and listings are tried at most three times with a short backoff.
  Writes are sent once. After `unavailable` a write may
  have been applied, so read the record before trying again.
- `Admin.Failure.code()` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Verification

Run `mvn test` for generated-key tests covering rollover and retirement,
wrong audience, issuer and nonce, invalid time windows, tampering, malformed
input, UserInfo mismatch, simulated outage and concurrent replay. The checks
also start Spring Boot applications against fixture servers on loopback ports
8081 and 8082, which must be free.
The test-only io.authika.LiveAdmin exercises a running administration example.
The io.authika.Live adapter accepts one synthetic SDK harness JSON
object on stdin. After `mvn test` on Linux or macOS run it with the following
classpath and pipe the fixture directly from the trusted harness.

```sh
java -cp "target/classes:target/test-classes:$HOME/.m2/repository/com/nimbusds/nimbus-jose-jwt/10.11.1/nimbus-jose-jwt-10.11.1.jar" io.authika.Live
```
