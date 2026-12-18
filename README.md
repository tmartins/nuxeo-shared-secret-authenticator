# Nuxeo Shared Secret Authenticator

An authentication plugin for Nuxeo that accepts a timestamped shared-secret
token in the password field of HTTP Basic authentication.

The bundle defines:

- the `SHARED_SECRET_AUTH` authentication plugin;
- the `ndriveBind` specific authentication chain for URLs matching
  `(.*)/authentication/token.*`;
- a fallback to Nuxeo's `BASIC_AUTH` plugin.

## How it works

The plugin reads the `Authorization` header and, when it starts with `Basic`,
decodes the Base64-encoded credentials.

The expected format is:

```text
Authorization: Basic base64(username:timestamp/token)
```

For example, the decoded credential has this shape:

```text
john:1735689600000/<base64-encoded-digest>
```

The token is the Base64-encoded digest of `secret:timestamp`, using the
configured digest algorithm:

```text
token = Base64(digest(secret + ":" + timestamp))
```

The plugin validates that the username and timestamp are present, recalculates
the token with the configured secret and digest algorithm, and verifies that
the timestamp is no more than `maxAge` seconds old. On success, it returns a
`UserIdentificationInfo` for the username. The username is therefore not
authenticated against an existing Nuxeo account or password; Nuxeo uses the
username supplied in the Basic authentication value.

## Configuration

The default configuration is in
[`auth-contrib.xml`](src/main/resources/OSGI-INF/auth-contrib.xml):

```xml
<authenticationPlugin
        name="SHARED_SECRET_AUTH"
        enabled="true"
        class="org.nuxeo.ecm.platform.ui.web.auth.portal.SharedSecretAuthenticator">
  <parameters>
    <parameter name="secret">secret</parameter>
    <parameter name="maxAge">300</parameter>
    <parameter name="digestAlgorithm">SHA-512</parameter>
  </parameters>
</authenticationPlugin>
```

Change the `<parameter name="secret">` value to a secret shared with your
authenticated client. The `secret` parameter is read by
[`SharedSecretAuthenticator`](src/main/java/org/nuxeo/ecm/platform/ui/web/auth/portal/SharedSecretAuthenticator.java)
during plugin initialization.

The parameters are:

- `secret`: shared secret used to calculate tokens.
- `maxAge`: maximum age of the timestamp, in seconds. The default is 300
  seconds (five minutes).
- `digestAlgorithm`: Java `MessageDigest` algorithm used to generate the token.
  The default and default XML contribution use `SHA-512`.

> **Security warning:** the XML contribution currently uses `secret` as the
> default value. Replace it before deploying the bundle. Always use HTTPS, keep
> the secret out of source control and client-side code, and rotate it when
> access is revoked. Debug logging can include authentication values, so keep
> shared-secret debug logging disabled in production.

## Authentication chain

The `ndriveBind` specific chain applies to requests whose URL matches:

```text
(.*)/authentication/token.*
```

The replacement chain tries:

1. `SHARED_SECRET_AUTH`
2. `BASIC_AUTH`

This means that requests matching the chain can be authenticated by the shared
secret plugin, while the remaining Basic authentication behavior is handled by
Nuxeo's standard `BASIC_AUTH` plugin.

## Example

The client must include a current Unix timestamp in milliseconds in the
username field and calculate the token from the shared secret and that same
timestamp. For example, using `john`, `1735689600000`, secret
`change-me-in-production`, and `SHA-512`:

```bash
# The expected token value depends on the timestamp and shared secret.
printf 'change-me-in-production:1735689600000' |
  openssl dgst -sha512 -binary |
  base64
```

Use the generated digest as the password and send the username, timestamp,
and token in `username:timestamp/token` form:

```bash
curl -H "Authorization: Basic <base64(username:timestamp/token)>" \
     "https://nuxeo.example.com/nuxeo/authentication/token"
```

The complete Basic credential must therefore be Base64-encoded:

```text
base64("john:1735689600000/<base64-token>")
```

The timestamp must remain synchronized between the client and server. The
configured `maxAge` should account for normal clock drift and request latency.

## Build

This project uses Maven and is based on the Nuxeo ECM parent POM
`org.nuxeo:nuxeo-ecm:2025.0.157`.

Build and test it with:

```bash
mvn clean package
```

The generated bundle is written to:

```text
target/nuxeo-shared-secret-authenticator-1.2-SNAPSHOT.jar
```

Deploy that JAR as a Nuxeo bundle according to the deployment method used by
your Nuxeo installation.

## Tests

Run the test suite with:

```bash
mvn test
```

The tests cover token validation, timestamp age, digest algorithm selection,
and Basic authentication request handling in
[`SharedSecretAuthenticatorTest`](src/test/java/org/nuxeo/ecm/platform/ui/web/auth/portal/SharedSecretAuthenticatorTest.java).
