# jaqsy.kz

Static site served at https://jaqsy.kz. The app links to
`/mail/privacy/` (`privacy-policy-url` in `ui/app.slint`), and the App Store
and Flathub require that page and the domain to be reachable.

Publish it with Cloudflare Pages: connect this repository, leave the build
command empty, set the output directory to `site`, and add `jaqsy.kz` as a
custom domain.
