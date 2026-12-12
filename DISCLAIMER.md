# Disclaimer: this is a public alpha

eznginx is a personal project that I'm sharing as it is. Treat it as **alpha software**.

- **I make no guarantees about its security.** It has had no independent security review or
  penetration test. It handles things that matter (TLS private keys, Cloudflare API tokens,
  passwords and the sign-in page in front of your apps), and it may contain vulnerabilities
  that neither of us knows about.
- **I make no guarantees that it works**, keeps working, or keeps your data. Updates can break
  things, and features can change or disappear without notice.
- **There is no promised support**, and no promised time to fix a security problem.

If you run it anyway:

- Don't let it be the only thing protecting something you can't afford to lose or leak.
- Never expose the admin UI (port 8000) to the internet. Keep it on `127.0.0.1` and use an SSH
  tunnel.
- Keep your own backups, including `secrets/credential_pepper`.
- Review the code and judge for yourself whether it fits your needs.

The software is provided "as is", without warranty of any kind, express or implied. You use it at
your own risk. To the fullest extent the law allows, I'm not liable for any damage, data loss,
security breach or other loss that comes from using it.

**Found a vulnerability?** Please report it privately with GitHub's "Report a vulnerability"
button on the repository's Security tab, not in a public issue.
