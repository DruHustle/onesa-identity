# Hosted Onesa sign-in

Auth0's Free plan can't change the hosted page template, but it can change the theme, the prompt text and the application names. The hosted sign-in (auth.onesa.eu) is built from those three alone. It is one consistent Onesa page for every app:

- **Logo:** the company icon (`https://onesa.eu/brand/icons/v1/onesa-company-180.png`, the boxed O). It reads on every app's background, light or dark. The frozen template (below) still paints AI, Factory, Intranet, Logistics and Robot & Drone dark, and the dark-ink onesa [UG] lockup vanishes there. Identity also serves the lockup at `https://account.onesa.eu/brand/v1/onesa-ug.svg` (`src/brand/onesa-ug.svg`), ready for when a template can be removed. Auth0 accepts only an HTTPS logo address. To change an image, put it under a new versioned path, because browsers keep each path for a day.
- **Colours:** the Onesa palette in `theme.json` (deep forest, green, navy and soft mint), with rounded cards and fields.
- **Text:** `text.json` names the app on every sign-in and sign-up screen ("Sign in to ${clientName}", "Create your ${clientName} account", with the browser tab to match), in English and German. Descriptions stay plain. Password reset and email verification keep Auth0's plain defaults.
- **App names:** `app-names.json` holds each Auth0 application's name, as shown in those titles and in email subjects. A client that several products share gets a name that fits them all ("Onesa Mobile", "Onesa"). The Account app is named "Onesa", so its sign-up reads "Create your Onesa account".

Each product's own look stays on our pages: account.onesa.eu (`src/brands.js`) and the product's own entry screens.

In the production tenant's language settings, keep English (`en`) as the default and enable German (`de`). Auth0 picks the language from `ui_locales` or the browser. [Auth0 Universal Login internationalization](https://auth0.com/docs/customize/internationalization-and-localization/universal-login-internationalization)

From the repository root with Node 24, either log in with the `auth0` CLI or set `AUTH0_MANAGEMENT_TOKEN`. The token needs `read:branding`, `read:prompts` and `read:clients`. Applying also needs `update:branding`, `update:prompts` and `update:clients`.

```sh
node auth0/branding/sync.js --check                     # dry run: lists what differs, exit 1 if anything does
node auth0/branding/sync.js --apply ../_auth0-backups/x  # saves each object it changes there first, then verifies
```

Apply merges Onesa's labels into each prompt's existing overrides, so labels it doesn't own are kept. Rerun it after an interruption. Roll back by sending the saved `*-before.json` files back: `PATCH /branding/themes/{id}`, `PUT /prompts/{prompt}/custom-text/{language}`, and `PATCH /clients/{id}` with `{"name": …}`. Custom text alone doesn't enable registration on a connection, or approve access to a product.

## Per-app page template (parked on Free)

`template.js` generates `universal-login.liquid`, a page template that dressed the hosted sign-in in the look of the app a person came from. It is **parked**:

- The template endpoint (`/api/v2/branding/templates/universal-login`) answers 402 on Free for reads and writes.
- The template installed during the trial froze with outdated headers ("Smart Farmer", "PasoFi / An Onesa Mobile product").
- On 2026-12-12 we recorded the pages it produced (`evidence/frozen-template-2026-12-12/`). The owner approved deleting it, but the DELETE also answers 402 on Free, so it stays.
- So its header bars stay above the sign-in card, keyed to each app's Auth0 client: "Smart Logistics / Supply chain operations", "Smart Farmer / An Onesa product", "Smart Factory / Industrial operations", and "PasoFi / An Onesa Mobile product" (also on the shared Onesa Mobile client). So do its per-app colours. Only the card's text, the application names and the theme can change.

The parked template gives staff on the PasoFi customer login, email and password screens a link to [PasoFi staff sign-in](https://pasofi.mobile.onesa.eu/admin). The link starts a separate staff flow without forwarding any customer parameters. The shared Onesa Mobile client and sign-up and recovery screens stay unchanged. The current theme and prompt sync does not install this link.

Keep the generator and its tests. Use it again only on a plan that allows templates, after saving the current page.

## Account emails

`emails.js` generates the verify-email and reset-password emails from `src/brands.js` and `clients.json`, like the per-app sign-in page. A product's own Auth0 client gets that product's name, colours and support line; shared clients and other applications keep the Onesa look. Every product uses a light email body so text stays readable in mail apps. The subject uses the application's name.

```sh
node auth0/branding/emails.js --write   # regenerate auth0/branding/emails/*.json
node auth0/branding/emails.js --check   # exit 1 if they are stale
```

Apply each file as the Management API body of `PATCH /api/v2/email-templates/{template}` (use `POST /api/v2/email-templates` when the tenant has no such template yet), for example `auth0 api patch email-templates/verify_email --data "$(cat auth0/branding/emails/verify_email.json)"`. Each file carries the sender (`from`), which Auth0 requires when it creates a template; it is the Resend provider's default address. Templates need the tenant's own email provider (Resend). Roll back by disabling the template (`{"enabled": false}`) so Auth0 sends its default email.
