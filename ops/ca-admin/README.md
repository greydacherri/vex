# CA admin

A small password-protected page at `/admin/` that sets the contract address shown in the "CA" slot on the home
page. It writes one file, `data/ca.json`, which `site/landing.js` reads; with no file the slot says "coming soon".
Every change is appended to `data/ca-history.log` (not served).

- `server.mjs`: Node 18+, no dependencies, listens on `127.0.0.1` only. Writes need a logged-in session, the
  site's own `Origin`, a JSON body and the `X-Vex-Admin` header. Five wrong passwords lock that IP out for 15 minutes.
- `hash-password.mjs "<password>"`: prints the line for `/etc/vex-ca-admin.json` (scrypt). Use 16+ characters.
- `vex-ca-admin.service`: the systemd unit (runs as user `vexadmin`, can write only the data folder).
- `nginx-snippet.conf`: the two `location` blocks to add to the HTTPS `server` block.

Change the password: run `hash-password.mjs` on the server, put the output in `/etc/vex-ca-admin.json`, then
`systemctl restart vex-ca-admin`.
