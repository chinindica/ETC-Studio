# ETC. Studio website

- `/` – the public site (customer shop, coming later). Open to everyone.
- `/owner/` – the owners' dashboard. Login ID + password for each owner.
- Owners' data: one encrypted file (`owner-data.enc`) on the `data` branch of this repo. It is AES-GCM encrypted in the
  browser, so this public repo only ever holds scrambled text. Every save is a commit, so the branch history is a full backup.
- `/owner/logins.json` – each owner's GitHub access key + data key, locked with that owner's password.
- `/owner/setup.html` – makes logins.json (runs only in your browser).
