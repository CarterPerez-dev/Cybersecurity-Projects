<!-- ©AngelaMos | 2026 -->
<!-- PROVENANCE.md -->

# Recorded client handshakes

These two files hold ClientHellos of the programs below. They were recorded for
this project in December 2026 and carry the same license as the rest of it.

Only the TLS records and the QUIC packets are recordings. The headers around them
were generated, so that every handshake has a source address of its own. Those
addresses, the server `192.0.2.1`, the ports, and the times mean nothing.

## command-line-clients.pcap

Each program was started twice against a listener on the same machine that read
one TLS record and closed the connection: once with a server name,
`https://localhost:<port>/`, and once with an address,
`https://127.0.0.1:<port>/`. JA4 tells the two apart.

| Source | Program | Asked for | JA4 |
| --- | --- | --- | --- |
| `10.0.0.1` | curl 7.88.1 with OpenSSL 3.0 on Debian 12 | a server name | `t13d3112h2_e8f1e7e78f70_b26ce05bbdd6` |
| `10.0.0.2` | curl 8.12.1 with OpenSSL 3.3 on Alpine 3.21 | a server name | `t13d3112h2_e8f1e7e78f70_6bebaf5329ac` |
| `10.0.0.3` | curl 8.14.1 with OpenSSL 3.5 on Debian 13 | a server name | `t13d3013h2_1d37bd780c83_8537cf56674e` |
| `10.0.0.4` | curl 8.23.0 with OpenSSL 3.5 on Alpine 3.24 | a server name | `t13d3012h2_1d37bd780c83_882d495ac381` |
| `10.0.0.5` | GNU Wget 1.25.0 with GnuTLS on Debian 13 | a server name | `t13d291300_723694b0fccc_899037bd0b8c` |
| `10.0.0.6` | urllib of Python 3.11.2 with OpenSSL 3.0 on Debian 12 | a server name | `t13d3113h1_e8f1e7e78f70_d339722ba4af` |
| `10.0.0.7` | urllib of Python 3.13.5 with OpenSSL 3.5 on Debian 13 | a server name | `t13d3014h1_1d37bd780c83_5ae85263eb3b` |
| `10.0.0.8` | urllib of Python 3.14.10 with OpenSSL 3.5 from the python:3.14-slim image | a server name | `t13d1714h1_ab0a1bf427ad_5ae85263eb3b` |
| `10.0.0.9` | requests 2.32.3 on Python 3.13.5 with OpenSSL 3.5 on Debian 13 | a server name | `t13d3013h1_1d37bd780c83_8537cf56674e` |
| `10.0.0.10` | net/http of Go 1.26.10 | a server name | `t13d1312h2_f57a46bbacb6_ab7e3b40a677` |
| `10.0.0.11` | fetch of Node.js 26.13.0 | a server name | `t13d5212h1_b262b3658495_8e6e362c5eac` |
| `10.0.0.12` | the https module of Node.js 26.13.0 | a server name | `t13d521100_b262b3658495_8e6e362c5eac` |
| `10.0.0.13` | curl 7.88.1 with OpenSSL 3.0 on Debian 12 | an IP address | `t13i3111h2_e8f1e7e78f70_b26ce05bbdd6` |
| `10.0.0.14` | curl 8.12.1 with OpenSSL 3.3 on Alpine 3.21 | an IP address | `t13i3111h2_e8f1e7e78f70_6bebaf5329ac` |
| `10.0.0.15` | curl 8.14.1 with OpenSSL 3.5 on Debian 13 | an IP address | `t13i3012h2_1d37bd780c83_8537cf56674e` |
| `10.0.0.16` | curl 8.23.0 with OpenSSL 3.5 on Alpine 3.24 | an IP address | `t13i3011h2_1d37bd780c83_882d495ac381` |
| `10.0.0.17` | GNU Wget 1.25.0 with GnuTLS on Debian 13 | an IP address | `t13i291200_723694b0fccc_899037bd0b8c` |
| `10.0.0.18` | urllib of Python 3.11.2 with OpenSSL 3.0 on Debian 12 | an IP address | `t13i3112h1_e8f1e7e78f70_d339722ba4af` |
| `10.0.0.19` | urllib of Python 3.13.5 with OpenSSL 3.5 on Debian 13 | an IP address | `t13i3013h1_1d37bd780c83_5ae85263eb3b` |
| `10.0.0.20` | urllib of Python 3.14.10 with OpenSSL 3.5 from the python:3.14-slim image | an IP address | `t13i1713h1_ab0a1bf427ad_5ae85263eb3b` |
| `10.0.0.21` | requests 2.32.3 on Python 3.13.5 with OpenSSL 3.5 on Debian 13 | an IP address | `t13i3012h1_1d37bd780c83_8537cf56674e` |
| `10.0.0.22` | net/http of Go 1.26.10 | an IP address | `t13i1311h2_f57a46bbacb6_ab7e3b40a677` |
| `10.0.0.23` | fetch of Node.js 26.13.0 | an IP address | `t13i5211h1_b262b3658495_8e6e362c5eac` |
| `10.0.0.24` | the https module of Node.js 26.13.0 | an IP address | `t13i521000_b262b3658495_8e6e362c5eac` |

These programs sent the same JA4 as one in the table, and their handshakes are
not in the file: curl 8.17.0 on Alpine 3.23, curl 8.14.1 limited to HTTP/1.1
(the same as requests 2.32.3), GNU Wget 1.21.3 on Debian 12, Go 1.25.14, and
the fetch of Node.js 22.23.5 and 24.22.2.

## browsers.pcap

A browser does not always send the same hello. It adds an extension when it
resumes a session, and it has another cipher list for QUIC. So each one was
recorded in three ways, and all of them by name and by address.

Every browser ran headless, with a new profile, in a network namespace that only
held a server on `localhost`. The server gave out session tickets and closed the
connection after every answer, so the pictures in its page made the browser come
back. Nothing answered on the UDP port. Chromium and Chrome were told to use QUIC
with `--origin-to-force-quic-on`, and Firefox with the setting
`network.http.http3.alt-svc-mapping-for-testing`.

| Source | Program | Asked for | Over | JA4 |
| --- | --- | --- | --- | --- |
| `10.0.1.1` | Chromium 141 on Debian 13 | a server name | TCP | `t13d1516h2_8daaf6152771_d8a2da3f94cd` |
| `10.0.1.2` | Chromium 141 on Debian 13 | a server name | TCP, resuming a session | `t13d1517h2_8daaf6152771_b6f405a00624` |
| `10.0.1.3` | Chromium 141 on Debian 13 | a server name | QUIC | `q13d0311h3_55b375c5d22e_653d80c3fe9d` |
| `10.0.1.4` | Chromium 141 on Debian 13 | an IP address | TCP | `t13i1515h2_8daaf6152771_d8a2da3f94cd` |
| `10.0.1.5` | Chromium 141 on Debian 13 | an IP address | TCP, resuming a session | `t13i1516h2_8daaf6152771_b6f405a00624` |
| `10.0.1.6` | Chromium 141 on Debian 13 | an IP address | QUIC | `q13i0310h3_55b375c5d22e_653d80c3fe9d` |
| `10.0.1.7` | Google Chrome 154 on Linux | a server name | TCP | `t13d1517h2_8daaf6152771_cb7bf5808d99` |
| `10.0.1.8` | Google Chrome 154 on Linux | a server name | TCP, resuming a session | `t13d1518h2_8daaf6152771_e2d80978ab2e` |
| `10.0.1.9` | Google Chrome 154 on Linux | a server name | QUIC | `q13d0312h3_55b375c5d22e_178839b6cec1` |
| `10.0.1.10` | Google Chrome 154 on Linux | an IP address | TCP | `t13i1516h2_8daaf6152771_cb7bf5808d99` |
| `10.0.1.11` | Google Chrome 154 on Linux | an IP address | TCP, resuming a session | `t13i1517h2_8daaf6152771_e2d80978ab2e` |
| `10.0.1.12` | Google Chrome 154 on Linux | an IP address | QUIC | `q13i0311h3_55b375c5d22e_178839b6cec1` |
| `10.0.1.13` | Firefox 140 ESR on Debian 13 | a server name | TCP | `t13d1717h2_5b57614c22b0_3cbfd9057e0d` |
| `10.0.1.14` | Firefox 140 ESR on Debian 13 | a server name | TCP, resuming a session | `t13d1717h2_5b57614c22b0_e6dcd7ae0a9e` |
| `10.0.1.15` | Firefox 140 ESR on Debian 13 | a server name | QUIC | `q13d0314h3_55b375c5d22e_61e396c58b1f` |
| `10.0.1.16` | Firefox 140 ESR on Debian 13 | an IP address | TCP | `t13i1716h2_5b57614c22b0_3cbfd9057e0d` |
| `10.0.1.17` | Firefox 140 ESR on Debian 13 | an IP address | TCP, resuming a session | `t13i1716h2_5b57614c22b0_e6dcd7ae0a9e` |
| `10.0.1.18` | Firefox 140 ESR on Debian 13 | an IP address | QUIC | `q13i0313h3_55b375c5d22e_61e396c58b1f` |

## Verifying

Wireshark computes JA4 on its own:

```sh
tshark -r testdata/clients/browsers.pcap -Y tls.handshake.type==1 \
    -T fields -e ip.src -e tls.handshake.ja4
```

Its values for `command-line-clients.pcap` are the ones above, and so are those for
`browsers.pcap` but for the four handshakes of Chrome over TCP. Chrome puts a
random GREASE value among its signature algorithms there. JA4 leaves GREASE out,
and Wireshark 4.4 forgets to do so in this one list.

The SHA-256 of `command-line-clients.pcap` is
`baab4fee692c26e6623af8b7f02ef1c3ac94a7bbf2a3fdbc1aac8756e35b3518`, and that of
`browsers.pcap` is
`e27d0e2a0c0d31835d3546002887ac32bc76560a55bc32b603831996a8e8d805`.
