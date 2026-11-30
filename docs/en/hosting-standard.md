# MOSAIC Hosting Standard, edition 1 (MHS-1)

**English** · [한국어](../ko/hosting-standard.md)

Rules for sites and servers that run a `.mosaic` native service or a multi-entry endpoint.
The [protocol](protocol.md) defines what the network guarantees; this document defines **what an operator must not
undo**. However strong the mixnet is, a page that loads one font from a third-party CDN, or a backend reachable on
a public IP, ends anonymity right there.

The keywords **MUST / MUST NOT / SHOULD / MAY** are used as in RFC 2119.
Rules marked `[auto]` are checked by `mosaic check` (§8).

## 1. Scope and terms

| Term | Meaning |
|---|---|
| Service | A `.mosaic` address published with `mosaic serve`. Reached end-to-end encrypted, with no exit |
| Endpoint | A public domain's server run with `mosaic endpoint`. It receives fragments from several exits and reassembles them itself |
| Backend | The actual web server behind a service or endpoint (nginx, an app server, …) |
| Operator | Whoever runs the above |

The two kinds face different threats. A **service** exists to hide the operator's location (IP). An **endpoint** is
a server whose location is public; the goal is to protect users and to keep any exit from monopolizing traffic.
Each rule says what it applies to (S = service, E = endpoint).

## 2. Keys

- **2.1 (S, E) MUST** generate identity keys (Ed25519), E2E keys (X25519 + ML-KEM-768) and an endpoint's link keys
  on the operator's own server, and keep key files readable only by their owner (0600). `mosaic init` and the
  commands themselves do this by default, and refuse an existing key file that others can read or write.
- **2.2 (S) MUST NOT** use a service key for any other identity (the operator's public site, another service).
  Reusing keys links the identities.
- **2.3 (S, E) SHOULD** back up key files to encrypted storage. A `.mosaic` address is derived from the identity
  key: lose the key and you lose the address.
- **2.4 (S, E) MUST** replace keys immediately when a leak is suspected, and retire the old address or descriptor.
  A leaked E2E key lets an attacker impersonate the service in future sessions; thanks to the hybrid ratchet,
  content of finished sessions stays protected.

## 3. Endpoint descriptor (E)

- **3.1 MUST** serve the signed descriptor produced by `mosaic endpoint --well-known-out` unchanged at
  `https://<domain>/.well-known/mosaic.json`. `[auto]`
- **3.2 MUST** have a `domain` equal to the domain serving the document; browsers ignore it otherwise. `[auto]`
- **3.3 MUST** have a valid signature. Editing it by hand breaks the signature. `[auto]`
- **3.4 SHOULD** offer 3 or more entry ports, so the fragments of a message spread over different exits. `[auto]`
- **3.5 SHOULD** regenerate and republish the descriptor at least weekly (`published` no older than 7 days). `[auto]`
- **3.6 MUST** serve the descriptor **over HTTPS only**. The domain's certificate is what vouches for the binding;
  over HTTP an exit could swap the descriptor.
- **3.7 SHOULD** add the header `Mosaic-Endpoint: /.well-known/mosaic.json` to HTML responses so that the MOSAIC
  browser discovers the endpoint automatically.
- **3.8 MUST** accept only MOSAIC link handshakes on entry ports; run no other service on them.

## 4. Backend

- **4.1 (S) MUST** bind the backend to loopback (127.0.0.1, ::1) or an isolated internal network. If a service's
  backend answers on a public IP, anyone can find the same pages at that IP and link the `.mosaic` address to the
  server's location. `[auto]`
- **4.2 (S, E) MUST** make sure the service or endpoint process can reach the backend. `[auto]`
- **4.3 (S) MUST NOT** let the backend make outbound connections while serving requests (external APIs, remote image
  resizing, webhooks, remote logging). Outbound connections reveal the server's location and timing, and line up
  with users' request times for correlation. If one is unavoidable, send it through a MOSAIC client (SOCKS5) too.
- **4.4 (S) SHOULD** run the service host and backend on a machine (or VM or container) dedicated to MOSAIC, so other
  public services on the same machine don't reveal outages or restart times together with it.
- **4.5 (S, E) MUST** answer requests whose `Host` is the `.mosaic` address; make sure a reverse proxy's default
  virtual host doesn't serve another site instead.

## 5. Content

- **5.1 (S, E) MUST NOT** load subresources from other origins (images, styles, fonts, media, iframes, analytics
  pixels). Serve every resource from the same `.mosaic` address or the same endpoint domain. A third-party resource
  tells that party the user is viewing this page right now, and breaks the "no exit" property of `.mosaic` (it must
  be fetched through an exit). **Navigation links** (`<a href>`) to other sites are fine: they are followed only
  when clicked, and then through MOSAIC. `[auto]`
- **5.2 (S, E) MUST** work without scripts. The MOSAIC browser never runs scripts or event handlers (sanitizer plus
  CSP `script-src 'none'`). Use plain `<form method=get|post>` for forms and HTML/CSS for menus. `[auto]` (warning)
- **5.3 (S, E) SHOULD** keep pages light; mixnet bandwidth is deliberately uniform and limited. Aim for at most
  500 KB of HTML + CSS + images for the first screen, and serve images at the size they're shown.
- **5.4 (S, E) MUST NOT** redirect to another host (especially from `.mosaic` to a public domain); that creates
  connections through an exit the user didn't ask for. `[auto]`
- **5.5 (S, E) SHOULD NOT** advertise other transports (`Alt-Svc`, app deep links, QUIC hints). MOSAIC clients ignore
  them, but they can pull users who open the page in another browser out of the mixnet. `[auto]` (warning)
- **5.6 (S, E) MUST NOT** fingerprint (collecting screen size, font lists, time zone, etc. via CSS media queries or
  forms). MOSAIC users hide in a crowd by sending identical headers; this splits the crowd.
- **5.7 (S, E) SHOULD** avoid cookies unless login is needed. If used, make them session cookies with
  `HttpOnly; SameSite=Strict`, plus `Secure` on endpoints.

## 6. Operational security

- **6.1 (S, E) SHOULD** turn off headers that reveal software or versions (`Server: nginx/1.25.3`, `X-Powered-By`).
  Versions invite exploits and link the service to public servers with the same setup. `[auto]` (warning)
- **6.2 (S, E) MUST NOT** log per-request identifying data. For a service the backend only ever sees loopback, so
  IPs mean nothing, but precise times and paths can be lined up with a network observer's records. If you need
  error statistics, round times to the hour and delete logs within 30 days.
- **6.3 (S, E) SHOULD** rate-limit and size-limit requests at the backend. MOSAIC limits E2E session starts (INIT
  within 600 s) and bounds its waiting queues, but application-level abuse is the backend's to stop.
- **6.4 (S) SHOULD** keep the service host's clock in sync (NTP). A badly wrong clock makes descriptors rejected
  (±600 s on publication time), and clock skew itself is a fingerprint.
- **6.5 (S) SHOULD** spread the service host over several gateways (2 by default, 3 with the Maximum level), so it
  stays reachable when one gateway goes down.
- **6.6 (S, E) MUST** keep MOSAIC up to date. When the protocol version changes (`MOSAIC/2` → next), old versions can
  no longer join the network.

## 7. Telling users

- **7.1 (S, E) SHOULD** explain on the site how to reach it over MOSAIC and give the `.mosaic` address (or endpoint
  domain). Publish the address through other channels as well (signed announcements, official social accounts) so
  users can tell it apart from phishing addresses.
- **7.2 (E) MAY** add the `Mosaic-Endpoint` header to the public website so MOSAIC browser users move to the
  multi-entry route automatically.

## 8. Conformance check

```bash
# .mosaic service: inspect the backend directly
mosaic check --target 127.0.0.1:8080 --site <address>.mosaic --path / --path /about

# Endpoint: backend plus the .well-known descriptor
mosaic check --target 127.0.0.1:8443 --site shop.example --well-known /srv/www/.well-known/mosaic.json
```

Each output line is `PASS`, `WARN` (SHOULD violated) or `FAIL` (MUST violated) with the rule number. Any `FAIL`
makes the exit code 1, so you can put it in a deployment pipeline.

The automatic check only covers what a machine can see. Rules that need a look inside the server, such as 4.3
(outbound connections), 6.2 (logs) and 6.4 (clock), are the operator's to verify. Passing the check does not mean
all of MHS-1 is met.

## 9. Editions

This document is MHS-1. When rules get stricter the edition number goes up and the checker prints it. Rule numbers
are never reused across editions.
