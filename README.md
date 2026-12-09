# Nuxeo Shared Secret Authenticator

An authentication plugin for Nuxeo that accepts a shared secret in the password
field of HTTP Basic authentication.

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
Authorization: Basic base64(username:shared-secret)
```

For example, with the username `john` and secret `secret`, the decoded credential
is `john:secret`.

If the password portion exactly matches the configured secret, the plugin
returns a `UserIdentificationInfo` for the supplied username. The username
is therefore not authenticated against an existing Nuxeo account or password;
Nuxeo uses the username supplied in the Basic authentication value.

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
  </parameters>
</authenticationPlugin>
```

Change the `<parameter name="secret">` value to a secret shared with your
authenticated client. The `secret` parameter is read by
[`SharedSecretAuthenticator`](src/main/java/org/nuxeo/ecm/platform/ui/web/auth/portal/SharedSecretAuthenticator.java)
during plugin initialization.

> **Security warning:** the XML contribution currently uses `secret` as the
> default value. Replace it before deploying the bundle. Always use HTTPS, keep
> the secret out of source control and client-side code, and rotate it when
> access is revoked.

The bundle also currently logs the complete `Authorization` header at error
level. This can expose credentials and shared secrets in Nuxeo logs. It should
not be enabled in a production environment until that logging is removed or
replaced with sanitized diagnostic logging.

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

Generate a Basic authentication header with your username and secret:

```bash
printf 'john:change-me-in-production' | base64
```

Then send a request through the configured token URL, for example:

```bash
curl -H "Authorization: Basic <base64-credentials>" \
     "https://nuxeo.example.com/nuxeo/authentication/token"
```

Replace `<base64-credentials>` with the complete Base64 value generated for
`username:secret`.

## Build

This project uses Maven and is based on the Nuxeo ECM parent POM
`org.nuxeo:nuxeo-ecm:2025.0.157`.

Build and test it with:

```bash
mvn clean package
```

The generated bundle is written to:

```text
target/nuxeo-shared-secret-authenticator-1.0-SNAPSHOT.jar
```

Deploy that JAR as a Nuxeo bundle according to the deployment method used by
your Nuxeo installation.

## Tests

The test suite is minimal:

```bash
mvn test
```

At present,
[`SharedSecretAuthenticatorTest`](src/test/java/org/nuxeo/SharedSecretAuthenticatorTest.java)
is a placeholder and does not implement authentication assertions.
