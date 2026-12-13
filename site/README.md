# jaqsy.kz

Static site served at https://jaqsy.kz. The app links to
`/mail/privacy/` (`privacy-policy-url` in `ui/app.slint`), and the App Store
and Flathub require that page and the domain to be reachable.

The site is deployed by hand as a Cloudflare Worker with static assets
(`jaqsy-site`), with `npx wrangler deploy` from a maintainer's computer.
There is no automatic deployment from GitHub: after changing these files,
deploy them again.
