# elipticcursed.dev

Static site that checks whether a GitHub user's public SSH and GPG keys use elliptic-curve crypto. Everything runs in the visitor's browser against the public GitHub API (`/users/:u/keys`, `/ssh_signing_keys`, `/gpg_keys`), which sends `Access-Control-Allow-Origin: *`. `github.com/<u>.keys` does not, so it can't be used from the browser.

Hosted on Cloudflare Workers static assets (free tier; static asset requests are not billed).

## Layout

- `public/keys.js` — SSH/OpenPGP key parsing and risk classification (no DOM, unit tested)
- `public/app.js` — UI
- `public/_headers` — CSP and other response headers
- `test/` — `npm test` (node's built-in runner, no dependencies)

## Develop / deploy

```sh
npm test
npx wrangler dev        # local server
npx wrangler login      # once
npx wrangler deploy     # publishes and attaches elipticcursed.dev as a custom domain
```
