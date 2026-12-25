# Deploykin WAF

Checks requests for nginx on servers managed by Deploykin. Built on
[Coraza](https://coraza.io).

nginx keeps serving the site itself. Requests that carry a body or look
suspicious are first shown to this service over a unix socket; it answers 403
or `X-Accel-Redirect`, and nginx goes on. If the service is down, nginx serves
the site without it.

The rules and the choices for every site come from the panel as two files:

- `rules.conf`: SecLang rules. They only detect.
- `policy.json`: what each rule does on each site (`off`, `watch`, `block`),
  exceptions, trusted addresses.

`kill -HUP` reloads both; if either is broken, the previous ones stay in force.

```
deploykin-waf -check -rules rules.conf -policy policy.json
curl --unix-socket /run/deploykin-waf/status.sock http://status/
```

`internal/engine/testdata` holds the rules together with ordinary requests that
must pass and attacks that must be recognised. After changing the rules in the
panel, copy them here.
