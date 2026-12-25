# Origin lockdown

The WAF and the firewall only protect what goes through WaFi. An origin
that answers anyone lets an attacker go around both. Two locks close that
door; use both.

1. **The network:** only the gateway may reach the origin's ports.
2. **Each request:** proof that it came through WaFi, which the origin
   checks.

## 1. The network

`scripts/deploy.py lock-origin` writes two NSG rules on the origin's
network security group: allow the gateway's address to the origin's ports,
then deny every other source (the virtual network included).

```bash
scripts/deploy.py ENV.json lock-origin \
  --nsg-resource-group rg-shop --nsg nsg-shop-backend --ports 443,8080 \
  [--source 20.1.2.3/32]      # the gateway (default: its public IP)
  [--load-balancer]           # also Azure load balancer health probes
  [--dry-run]                 # print the az commands only
```

An origin reached over a private network sees the gateway's private
address: give that with `--source`.

## 2. Each request

```toml
[[sites]]
hosts = ["shop.example.com"]
upstreams = ["https://10.0.2.5"]
origin_auth = { secret_file = "/etc/wafi/origin.secret" }   # 32+ characters
# mode = "hmac"            # default; or "static"
# header = "x-wafi-origin" # default
```

### HMAC (default)

Every upstream request carries

```
X-WaFi-Origin: t=<unix seconds>,sig=<hex>
sig = HMAC-SHA256(secret, "<t>|<METHOD>|<host>|<path and query>")
```

over the request as the origin receives it. `METHOD` is upper case, `host`
is the Host header in lower case, and the path keeps its query string. The
origin accepts a value that is at most 300 seconds old (either way) and
signed with its secret. A client's own value for the header never reaches
the origin: WaFi replaces it.

**Test vector.** Secret `0123456789abcdef0123456789abcdef`, `t = 1700000000`,
`GET`, host `shop.example.com`, path `/cart?id=7`:

```
sig = 73bff22c02a15c438c01cf75559fec1c71794c957ec8c238e45eb3f378a72d00
```

`wafi-gateway origin sign` and `wafi-gateway origin verify` produce and check
values, for scripts and to test an origin's implementation.

**What the signature covers.** The method, host, path and query, and the
time: not the body or other headers. Anyone who sees a signed request (on
the wire, in a log, or reflected back by an endpoint that echoes request
headers) can send the origin other requests to the same path, with any
body, for up to `max_age` seconds. So keep the link to the origin on TLS,
keep the header out of logs, and do not echo request headers back.

**Python**

```python
import hmac, hashlib, time

def came_through_wafi(value, method, host, path, secrets, max_age=300):
    parts = dict(p.strip().split("=", 1) for p in value.split(",") if "=" in p)
    try:
        t = int(parts["t"])
    except (KeyError, ValueError):
        return False
    if abs(time.time() - t) > max_age:
        return False
    message = f"{t}|{method.upper()}|{host.lower()}|{path}".encode()
    return any(
        hmac.compare_digest(hmac.new(s.encode(), message, hashlib.sha256).hexdigest(), parts.get("sig", ""))
        for s in secrets
    )
```

**Node.js**

```js
const crypto = require("crypto");
function cameThroughWafi(value, method, host, path, secrets, maxAge = 300) {
  const parts = Object.fromEntries(value.split(",").map(p => p.trim().split("=", 2)));
  const t = Number(parts.t);
  if (!Number.isInteger(t) || Math.abs(Date.now() / 1000 - t) > maxAge) return false;
  const message = `${t}|${method.toUpperCase()}|${host.toLowerCase()}|${path}`;
  return secrets.some(s => {
    const sig = crypto.createHmac("sha256", s).update(message).digest("hex");
    return parts.sig && sig.length === parts.sig.length &&
      crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(parts.sig));
  });
}
```

**Go**

```go
func CameThroughWafi(value, method, host, path string, secrets []string, maxAge int64) bool {
	var t int64
	var sig string
	for _, p := range strings.Split(value, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		switch k {
		case "t":
			t, _ = strconv.ParseInt(v, 10, 64)
		case "sig":
			sig = v
		}
	}
	if d := time.Now().Unix() - t; d > maxAge || -d > maxAge {
		return false
	}
	msg := fmt.Sprintf("%d|%s|%s|%s", t, strings.ToUpper(method), strings.ToLower(host), path)
	for _, s := range secrets {
		m := hmac.New(sha256.New, []byte(s))
		m.Write([]byte(msg))
		if hmac.Equal([]byte(hex.EncodeToString(m.Sum(nil))), []byte(sig)) {
			return true
		}
	}
	return false
}
```

### Static

`mode = "static"` puts the secret itself in the header, for origins that
can only compare a header with a value. It is weaker: whoever sees one
request to the origin has the secret. Keep the origin's traffic on TLS or on
a private network. nginx:

```nginx
if ($http_x_wafi_origin != "the-secret-from-origin.secret") {
    return 403;
}
```

### Rotating the secret

1. Give the origin the new secret next to the old one (both accepted).
2. Write the new secret to `secret_file` and reload WaFi
   (`systemctl reload wafi-gateway`).
3. Remove the old secret from the origin.

`wafi-gateway origin verify --secret-file NEW --previous-secret-file OLD`
accepts either during step 1.

## Upstream mTLS

Where the origin can ask for a client certificate, `upstream_tls` on the
route (a client certificate and private CAs) proves the gateway's identity
at the TLS layer, with no application code. See *Sites* in `gateway.md`.
