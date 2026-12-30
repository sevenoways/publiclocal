# Draft: community post and creator outreach

Drafts for you to edit and post yourself. Nothing here has been published.

## 1. Post for dev communities (Facebook groups, LinkedIn, Reddit r/webdev, r/selfhosted, dev.to)

**Title options**

- I built a localhost tunnel where the link is encrypted, gated and temporary by default
- Every "ngrok alternative" gets the same three objections. Here is how I answered them.
- Free HTTPS links for localhost, with the security ngrok charges for

**Body**

Every week someone posts a new "expose localhost" tool, and every thread gets the same three replies: "no TLS", "another expose-my-private-data service", and "just use Tailscale". They are fair. I spent the last few months building PublicLocal around those exact complaints.

Is the link encrypted? Always. Every link is HTTPS with a real certificate, including custom domains. There is no plain-HTTP mode.

Who can open it? Your call, in one flag. `--password` for a shared secret or named users, `--allow-github you,yourorg` so only chosen GitHub accounts get in, `--allow-ip` for an office range, `--max-visits 5` or `--expires 2h` so the link closes itself. Visitors see a warning page before the first request, so a stray click never hits your dev server unannounced.

Why not Tailscale? Use it when everyone who needs access is someone you can invite. A tunnel is for the rest: a Stripe webhook, an OAuth callback, a client who will not install anything. Those need a public URL. This gives you one with the access controls of a private network.

And if you do not want a third party in the path at all, the server is open source. Point a domain at a small VPS and run `publiclocal server --domain yourdomain.com`.

Other things that took longer than the tunnel itself: webhook signature verification for Stripe, GitHub, Slack and Shopify, request replay and diff, mock routes, chaos flags for testing retries, a VS Code extension, a browser extension, a GitHub Action, and team sharing.

Free, open source, one binary for Windows, macOS and Linux: https://publiclocal.app

Happy to answer anything about the security model. The design choices are in the docs and the code is on GitHub.

**Notes for posting**

- Lead with the security angle, not "look what I built". The audience in those threads is sceptical of the category and rewards people who answer the objections first.
- Post as yourself, not as a brand page. Reply to every comment in the first two hours.
- Add one screenshot: the inspector with a verified Stripe webhook, or the warning page. Not the landing page.
- Do not post it as a comment under someone else's launch.

## 2. Short version (X, Mastodon, Bluesky)

Shipped PublicLocal 1.6: free HTTPS links for localhost, open source, self-hostable.

The bit nobody else does: links are gated by default. Password, named users, GitHub accounts, IP ranges, visit caps, expiry. Plus verified webhooks, replay, diff, teams, UDP.

https://publiclocal.app

## 3. Message to RammCodes (and similar creators)

Subject: an open-source tunnel that answers the comments on your hemo post

Hi, I saw your hemo post and the replies underneath it: no TLS, "another expose my private data service", "just use Tailscale". I have spent a few months building an open-source tunnel around exactly those objections and thought it might make a follow-up your audience would like.

PublicLocal: free HTTPS links for localhost, open source, self-hostable, one binary for Windows, macOS and Linux. Every link is encrypted. Access is gated in one flag: password, named users, GitHub accounts, IP ranges, visit caps, expiry. On top of that: webhook signature verification for Stripe, GitHub, Slack and Shopify, request replay and diff, mock routes, a VS Code extension, a browser extension, a GitHub Action, team sharing, and a public status page.

Site: https://publiclocal.app
Code: https://github.com/sevenoways/publiclocal
Comparison with ngrok, including the "isn't this just exposing my data" section: https://publiclocal.app/ngrok-alternative#objections

No expectations. If you cover it and want a demo, screenshots or a quote, say the word.

Diaz Xavier, Sevenoways Innovations, Ireland

## 4. Other creators and places worth the same message

- The author of gotunnel (Ashik Reza) and hemo (Kartik Labhshetwar): friendly note, not a pitch. Builders in the same category share audiences and often link to each other.
- Hacker News "Show HN" with the security-defaults title. Post on a weekday morning US time.
- Product Hunt, once the browser extension is in a store so there is a second screenshot story.
- Newsletters that cover dev tools: Console.dev, TLDR Web Dev, Bytes, Changelog News. Each has a submit form.
