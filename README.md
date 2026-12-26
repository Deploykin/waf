# Deploykin WAF

Checks requests for nginx on servers managed by Deploykin. Built on
[Coraza](https://coraza.io).

nginx keeps serving the site itself. Requests that carry a body or look
suspicious are first shown to this service over a unix socket; it answers 403
or `X-Accel-Redirect`, and nginx goes on. If the service is down, nginx serves
the site without it.

The rules and the choices for every site come from the panel as two files:

- `rules.conf`: SecLang rules. They only detect.
- `policy.json`: what each rule does on each site (`off`, `watch`, `check`,
  `block`), exceptions, trusted addresses, and who has to pass the browser check.

## Browser check

A visitor of a protected page gets a small page of ours instead of the site. The
browser solves a task on it (a SHA-256 that starts with 16 zero bits), by itself
or after a press of a button, and is remembered for the time chosen in the panel.
Nothing is asked from third parties and nothing about the visitor is stored: the
task and the pass are signed, and the pass is tied to the site, the browser and
the network of the visitor.

It stops scripts that only send requests. It does not stop a bot that drives a
real browser, it only makes one more expensive.

Search engines are recognised by the name of their address, checked both ways
through DNS. Certificates, `robots.txt`, `manifest.json` and sitemaps are never
checked, and neither are the requests a server sends to its own sites.

## Running

`kill -HUP` reloads both; if either is broken, the previous ones stay in force.

```
deploykin-waf -check -rules rules.conf -policy policy.json
curl --unix-socket /run/deploykin-waf/status.sock http://status/
```

`internal/engine/testdata` holds the rules together with ordinary requests that
must pass and attacks that must be recognised. After changing the rules in the
panel, copy them here.
