# Hosted Onesa Account

The production Auth0 Universal Login theme uses the shared Onesa identity palette (deep forest, green, navy and soft mint), the Onesa logo, and rounded cards and fields. The account application uses the same palette and interaction styling. English and German overrides cover the combined and identifier-first sign-in and registration screens. The application name is supplied by Auth0 for each transaction. Credential entry, MFA, recovery, account linking and approval follow their existing flows.

In the production Auth0 tenant language settings, keep English (`en`) as the default and enable German (`de`). Auth0 selects a supported language for each transaction using the requested `ui_locales` or the browser language. The branding sync manages translations for both languages; language enablement and the default remain tenant settings. [Auth0 Universal Login internationalization](https://auth0.com/docs/customize/internationalization-and-localization/universal-login-internationalization)

From the repository root with Node 24, supply a short-lived Onesa management token in the environment through your credential manager. Use audience `https://onesa.eu.auth0.com/api/v2/` with `read:branding` and `read:prompts`; applying changes also requires `update:branding` and `update:prompts`.

```sh
node auth0/branding/sync.js --check
node auth0/branding/sync.js --apply
```

The command reads `AUTH0_MANAGEMENT_TOKEN`. Check mode reports differences with exit code 1. Apply updates the default theme and merges each prompt's owned labels into the existing language overrides, then reads them back. Rerun after an interruption. Coordinate theme and prompt edits with other tenant administrators while applying. Review by entering a protected application and following its sign-up link. Custom text alone does not enable registration on a connection or approve access to a product.

## Per-app sign-in page

`template.js` generates `universal-login.liquid`, the page template that gives the hosted sign-in the look of the app a person came from. Auth0 paints the focused field's label in the focus colour, so the generator uses an app's focus colour only when it reads as text (4.5:1) on the form, and otherwise the app's link colour. The default theme's `base_focus_color` follows the same rule.

On the Free plan the page-template endpoint (`/api/v2/branding/templates/universal-login`) answers 402 "A paid subscription is required" for reads and writes (checked 2026-12-09). The template already on the tenant keeps serving, but it can be neither read back nor replaced; the theme and prompt text (`sync.js`) can still be applied. Apply the regenerated template with `PUT` on that endpoint (`{"template": "…"}`) only once the tenant allows it, after saving the current one.

## Account emails

`emails.js` generates the verify-email and reset-password emails from `src/brands.js` and `clients.json`, like the per-app sign-in page. A product's own Auth0 client gets that product's name, colours and support line; shared clients and other applications keep the Onesa look. Every product uses a light email body so text stays readable in mail apps. The subject uses the application's name.

```sh
node auth0/branding/emails.js --write   # regenerate auth0/branding/emails/*.json
node auth0/branding/emails.js --check   # exit 1 if they are stale
```

Apply each file as the Management API body of `PATCH /api/v2/email-templates/{template}` (use `POST /api/v2/email-templates` when the tenant has no such template yet), for example `auth0 api patch email-templates/verify_email --data "$(cat auth0/branding/emails/verify_email.json)"`. Each file carries the sender (`from`), which Auth0 requires when it creates a template; it is the Resend provider's default address. Templates need the tenant's own email provider (Resend). Roll back by disabling the template (`{"enabled": false}`) so Auth0 sends its default email.
