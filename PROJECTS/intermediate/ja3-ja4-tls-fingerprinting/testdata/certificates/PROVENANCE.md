<!-- ©AngelaMos | 2026 -->
<!-- PROVENANCE.md -->

# Recorded certificates

`keytool.der` is a self-signed certificate. It was made for this project in
December 2026 and carries the same license as the rest of it. The key that belongs
to it is not in this repository.

keytool, which comes with Java, asks for the six parts of a name when it makes a
key. Here every question was answered with Enter, which stands for `Unknown`:

```sh
keytool -genkeypair -alias tomcat -keyalg RSA -keysize 2048 -validity 3650 \
    -keystore keystore.p12
keytool -exportcert -alias tomcat -keystore keystore.p12 -file keytool.der
```

A JA4X is made from the kinds of fields in a certificate and not from what they
say, so any other six answers give the same one:
`2166164053c1_2166164053c1_30d204a01551`. FoxIO lists it for servers of Cobalt
Strike.

| File | Made with | SHA-256 |
| --- | --- | --- |
| `keytool.der` | OpenJDK 21.0.8 on Debian 13 | `9d4d22abedc9150165e52739800e62593772b354ded1941e0c06e861ae720d3e` |
