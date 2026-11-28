# Security notes

## Before you publish or deploy

- **Never commit `config/config.php`.** It is in `.gitignore`. Keep the RADIUS secret and server addresses there, or in environment variables.
- **Rotate secrets that were ever in code.** If an older version of this project hard-coded a RADIUS secret or server IP and that version was shared or pushed anywhere public, change the secret on FreeRADIUS and the routers.
- **Scan before pushing:** `git grep -nE "secret|password|[0-9]{1,3}(\.[0-9]{1,3}){3}"` and check every hit.

## Things to know

- **The terminal is powerful.** Any signed-in admin who can open this page can run any RouterOS command on their own routers. Use strong passwords and two-factor sign-in for portal admins. The confirmation dialog is a convenience, not a security control.
- **Router passwords are stored as given** in `admin_routers.mikrotik_pass`. Consider encrypting that column at rest.
- **The API is not encrypted.** Keep it inside WireGuard. Do not expose port 8728 to the internet.
- **Ownership is enforced in queries.** Every router lookup includes `admin_id`. Keep that condition if you modify the queries.
- **CSRF protection** uses a per-session token sent in the `X-CSRF-Token` header. Keep it on every POST handler you add.
- **File permissions:** the provisioning folder should be readable only by root and the web server group, for example `chown root:www-data` and `chmod 640` on its files.

## Reporting a vulnerability

Please do not open a public issue. Contact the maintainers privately and include steps to reproduce.
