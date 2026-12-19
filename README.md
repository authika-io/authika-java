# Authika Java backend SDK

This Java 17+ library verifies one synthetic sign-in against the
[Authika loopback issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md).
It uses Nimbus JOSE + JWT and requires no Spring runtime. Anyone with local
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

## Use with Java or Spring Boot

```java
import io.authika.Login;

// At authorization start, bind this object to the pending browser transaction.
Login pending = new Login("http://127.0.0.1:8081/east", "east-web",
                          expectedNonce, trustedRealmJwksJson);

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
This is a usage pattern for Spring Boot, without auto-configuration.

Only east/east-web and west/west-web on 127.0.0.1 port 8081 are supported.
Generate a fresh unpredictable nonce per transaction. Obtain trusted JWKS
JSON from the configured realm's /keys endpoint independently of callback
data. Pin one public RSA key or two distinct key IDs during rollover. Supply
the refreshed set for new logins. Existing instances keep their key snapshot.
Discard pending logins during emergency revocation.

The client checks the RS256 signature, key ID, issuer, sole audience, nonce,
subject, issue time and expiry. It sends the opaque access token only to
the selected realm's UserInfo endpoint and checks for the same subject.
Connection and read timeouts are three seconds each. No redirects are followed.
Never log tokens, keys, nonces or callback bodies. The caller owns code
exchange, durable replay protection across replicas and session management.
Production issuers, admin operations and a Spring Security filter are outside
this demo. Require human security review before expanding its scope.

## Verification

Run `mvn test` for generated-key tests covering rollover and retirement,
wrong audience, issuer and nonce, invalid time windows, tampering, malformed
input, UserInfo mismatch, simulated outage and concurrent replay.
The test-only io.authika.Live adapter accepts one synthetic SDK harness JSON
object on stdin. After `mvn test` on Linux or macOS run it with the following
classpath and pipe the fixture directly from the trusted harness.

```sh
java -cp "target/classes:target/test-classes:$HOME/.m2/repository/com/nimbusds/nimbus-jose-jwt/10.11.1/nimbus-jose-jwt-10.11.1.jar" io.authika.Live
```
