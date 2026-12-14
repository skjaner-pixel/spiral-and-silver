# Private Reader's Studio (fictional orders only)

Admin URL: https://spiralandsilver.com/admin/studio
Editor: https://spiralandsilver.com/admin/editor

The private HTML is outside public/. The Worker verifies signed Cloudflare Access JWTs, issuer, audience, expiry, and the administrator email. Requests without valid authentication are denied, including when settings are missing. Alternate hostnames cannot access the admin routes.

## Cloudflare account setup
1. Zero Trust > Access > Applications: add a self-hosted application covering spiralandsilver.com/admin/* (also include /admin if desired).
2. Create an Allow policy for only your administrator email; enable One-time PIN login. Do not configure a bypass policy.
3. In the Worker settings > Variables and Secrets, set ACCESS_TEAM_DOMAIN (e.g. your-team.cloudflareaccess.com, no scheme), ACCESS_AUD (the application's audience tag), STUDIO_ALLOWED_EMAIL (the exact allowed login email). Keep secrets and account credentials out of GitHub.
4. Deploy, verify unauthenticated requests are denied or sent to Access login; verify the correct email can log in, other emails cannot, and the workers.dev and preview URLs cannot serve admin pages.
5. Test storefront and fictional order submission in the same browser, then open the private studio.

This is NOT a production order system. Existing fictional orders still use same-origin browser localStorage, and can be read by scripts on the public storefront. Authentication protects the page, not that storage. No customer data, payments, database, or email delivery are implemented. Do not collect real client information. A server-side database with authenticated APIs and verified payment webhooks is needed before launch.
