"""Generates the integration recipe pages. Run: python scripts/build-recipes.py

Each recipe is one search-friendly page: what to run, what to paste into the
provider's dashboard, how to check it, and the two or three things that go
wrong. The frame (head, header, footer) matches the rest of the site.
"""
import html
import json
import os
from datetime import date

HERE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site", "recipes")
TODAY = date.today().isoformat()

RECIPES = [
    dict(
        slug="stripe-webhooks-localhost",
        provider="Stripe",
        title="Test Stripe webhooks on localhost",
        description="Receive Stripe webhooks on your laptop with a public HTTPS link, check signatures and replay events while you build the handler.",
        intro="Stripe can only call a public HTTPS URL. PublicLocal gives your local server one in a single command, checks every event's signature as it arrives, and lets you replay an event against your handler as often as you like.",
        steps=[
            ("Start the tunnel with signature checks",
             "publiclocal http --verify stripe:whsec_... 3000",
             "Use the signing secret from the endpoint you create in the next step (Stripe shows it as <code>whsec_…</code>). Every event is then marked ✓ or ✗ in your terminal, so a failing handler and a wrong secret are never confused. Add <code>--verify-strict</code> to refuse bad signatures before they reach your code."),
            ("Add the endpoint in Stripe",
             "https://k7xq2m.publiclocal.app/webhooks/stripe",
             "In the Stripe Dashboard open <em>Developers → Webhooks → Add endpoint</em>, paste your link with your handler's path, and pick the events you need. Stripe's test mode and live mode have separate endpoints and secrets."),
            ("Send a test event",
             "stripe trigger payment_intent.succeeded",
             "With the Stripe CLI, or the <em>Send test event</em> button on the endpoint page. The request shows in your terminal and in the inspector at <code>localhost:4040</code> with its full body."),
            ("Replay while you fix the handler",
             "publiclocal replay --to 3000 --last 1",
             "Select the event in the inspector and press <em>Replay</em>, or use the command. No need to trigger a new payment each time. <code>publiclocal catch</code> records events before your handler even exists."),
        ],
        gotchas=[
            ("Stripe says the endpoint timed out", "Stripe waits a few seconds for a 2xx. Return 200 first and do slow work afterwards, or check the inspector for the status your handler returned."),
            ("Signature check fails", "You are using the secret from a different endpoint or mode (test vs live), or your framework parsed the body before you verified it. Stripe signs the raw bytes; verify those."),
            ("The link changed after a restart", "Links are remembered per port, so <code>publiclocal http 3000</code> comes back with the same address until it expires. Sign in for 7-day links, or use your own domain with <code>--domain</code>."),
        ],
        faq=[
            ("Does the warning page break Stripe?", "No. Only browsers see the warning page; webhooks, APIs and curl go straight to your app."),
            ("Can I keep one URL for the whole team?", "Yes: a signed-in user can attach a custom domain such as hooks.yourco.dev, and <code>--team</code> shares a link with your GitHub organisation."),
        ],
    ),
    dict(
        slug="shopify-webhooks-localhost",
        provider="Shopify",
        title="Receive Shopify webhooks on localhost",
        description="Point Shopify webhooks and app URLs at your laptop with a public HTTPS link, verify the HMAC and replay orders while you develop an app.",
        intro="Shopify apps need a public HTTPS URL for the app itself and for webhooks. PublicLocal provides one in a single command, verifies the HMAC header on every webhook, and replays orders so you can fix a handler without placing new test orders.",
        steps=[
            ("Start the tunnel",
             "publiclocal http --verify shopify:YOUR_API_SECRET --host-header localhost 3000",
             "The API secret key from your app's settings signs webhooks; <code>--verify</code> marks each one ✓ or ✗. <code>--host-header localhost</code> keeps frameworks that check the Host header happy."),
            ("Set the app URL and redirect",
             "https://k7xq2m.publiclocal.app",
             "In the Partner Dashboard set the <em>App URL</em> to your link and add <code>https://k7xq2m.publiclocal.app/auth/callback</code> (or your framework's path) to the allowed redirection URLs. With the Shopify CLI, pass <code>--tunnel-url https://k7xq2m.publiclocal.app:443</code>."),
            ("Subscribe to webhooks",
             "orders/create → https://k7xq2m.publiclocal.app/webhooks/orders",
             "Register the topics in your app's configuration or through the Admin API. Shopify sends a test delivery you can inspect at <code>localhost:4040</code>."),
            ("Replay an order",
             "publiclocal replay --to 3000 --id 4",
             "Pick the order webhook in the inspector and replay it against your app as often as needed; Shopify's own retries happen only on failures."),
        ],
        gotchas=[
            ("HMAC verification fails", "Verify the raw request body, not a parsed and re-serialised one, and use the API secret key, not the API key."),
            ("Shopify rejects the app URL", "It must be HTTPS with no port other than 443 and no trailing path mistakes. Your PublicLocal link already is; check for a stray trailing slash in redirect URLs."),
            ("The embedded app shows a blank page", "Your framework may refuse the Host header. Add <code>--host-header localhost</code> or allow the public hostname in its configuration."),
        ],
        faq=[
            ("Is the free server enough for app review?", "For development, yes. For a reviewable staging app use a signed-in 7-day link or your own domain so the URL stays stable."),
            ("Does PublicLocal store my orders?", "The server forwards and does not keep bodies. The inspector on your machine keeps the last 500 requests in memory; <code>publiclocal catch</code> writes to a local file you control."),
        ],
    ),
    dict(
        slug="twilio-webhooks-localhost",
        provider="Twilio",
        title="Test Twilio SMS and voice webhooks on localhost",
        description="Give Twilio a public HTTPS URL for your local server so incoming SMS and calls reach the code on your laptop, with request inspection and replay.",
        intro="Twilio calls your webhook for every incoming message or call, and it only accepts public URLs. PublicLocal makes your local TwiML handler reachable in one command and shows every request, including the form fields Twilio sends.",
        steps=[
            ("Start the tunnel",
             "publiclocal http 3000",
             "Your handler returns TwiML. The terminal feed shows each request with its status; the inspector at <code>localhost:4040</code> shows the full form body (From, To, Body and so on)."),
            ("Point the phone number at it",
             "https://k7xq2m.publiclocal.app/sms",
             "In the Twilio Console open your number and set <em>A message comes in</em> (or <em>A call comes in</em>) to your link plus your handler's path, method POST."),
            ("Send a text to the number",
             "12:01:04  POST   /sms   200   41 ms  54.172.60.0",
             "The request arrives within a second. If your handler errors, Twilio's debugger shows the error and the inspector shows exactly what your code returned."),
            ("Replay without texting again",
             "publiclocal replay --to 3000 --last 1",
             "Replay the same inbound message against your handler as you edit it. Twilio's own test credentials cannot do that."),
        ],
        gotchas=[
            ("Twilio reports an 11200 HTTP retrieval failure", "Your handler was slow or returned non-TwiML. Check the status and body in the inspector; Twilio needs a 200 with <code>Content-Type: text/xml</code> within about 15 seconds."),
            ("Signature validation fails", "Twilio signs the full URL as it called it. Validate against the public <code>https://</code> URL (from <code>X-Forwarded-Proto</code> and <code>X-Forwarded-Host</code>), not <code>http://localhost:3000</code>."),
            ("Nothing arrives", "Confirm the number's webhook was saved and that the method matches (Twilio defaults to POST). A quick <code>curl -X POST</code> at your link rules out the tunnel."),
        ],
        faq=[
            ("Can several developers share one number?", "Give each a link and switch the number's webhook, or use <code>--team</code> to share a stable link within your GitHub organisation."),
            ("Does the browser warning page affect Twilio?", "No. The warning is shown only to browsers; Twilio's requests pass straight through."),
        ],
    ),
    dict(
        slug="supabase-webhooks-localhost",
        provider="Supabase",
        title="Supabase database webhooks and auth hooks on localhost",
        description="Send Supabase database webhooks and auth hooks to your local server through a public HTTPS link, and replay them while you build.",
        intro="Supabase database webhooks and auth hooks call an HTTP endpoint whenever a row changes or a user signs up. With PublicLocal the endpoint can be the server on your laptop, so you develop the handler with real payloads and replay them freely.",
        steps=[
            ("Start the tunnel",
             "publiclocal http --password hook:S3CRET 3000",
             "Named users (<code>name:password</code>) keep strangers out. Supabase sends the credentials when you put them in the webhook URL or in a header, and your app sees the user name in <code>X-Forwarded-User</code>."),
            ("Create the database webhook",
             "https://hook:S3CRET@k7xq2m.publiclocal.app/hooks/orders",
             "In the Supabase dashboard open <em>Database → Webhooks → Create</em>, choose the table and events (insert, update, delete), and set the URL. Or add an <code>Authorization: Basic …</code> header instead of credentials in the URL."),
            ("Change a row",
             "insert into orders (total) values (12.50);",
             "Run it in the SQL editor. The webhook arrives with <code>type</code>, <code>table</code>, <code>record</code> and <code>old_record</code>; inspect it at <code>localhost:4040</code>."),
            ("Replay while you iterate",
             "publiclocal replay --to 3000 --last 1",
             "Replay the payload against your handler instead of inserting rows again. <code>publiclocal catch</code> records events before the handler exists."),
        ],
        gotchas=[
            ("The webhook never fires", "Database webhooks are per project and need the <code>pg_net</code> extension; check <em>Database → Webhooks</em> shows the trigger and that the events include the one you ran."),
            ("401 from the tunnel", "The password gate is working. Put the credentials in the URL or an Authorization header exactly as configured; the server strips them before your app sees the request."),
            ("Local Supabase (supabase start) cannot reach my link", "It can: the link is public. Make sure the webhook URL uses <code>https://</code> and the link name, not <code>localhost</code>."),
        ],
        faq=[
            ("Can I use this for Supabase Edge Functions calling my server?", "Yes, any outbound call from a function to your link works the same way."),
            ("How long does the link last?", "24 hours anonymously, 7 days signed in, and it is the same address again after a restart until then."),
        ],
    ),
    dict(
        slug="django-expose-localhost",
        provider="Django",
        title="Expose a Django dev server with a public HTTPS link",
        description="Share runserver with a public HTTPS URL for webhooks, OAuth callbacks and mobile testing, with ALLOWED_HOSTS and CSRF handled.",
        intro="Django's <code>runserver</code> refuses requests for hosts it does not know and blocks form posts from origins it does not trust. Two flags make a PublicLocal link work without touching settings.py.",
        steps=[
            ("Start the tunnel with a local Host header",
             "publiclocal http --host-header localhost 8000",
             "Django then sees <code>Host: localhost</code>, which <code>ALLOWED_HOSTS</code> accepts in DEBUG mode. The public name stays available in <code>X-Forwarded-Host</code>."),
            ("Allow the origin for forms (CSRF)",
             "CSRF_TRUSTED_ORIGINS = [\"https://*.publiclocal.app\"]",
             "Add this to your development settings so POSTs from the public link pass Django's origin check. For your own server use that domain instead. Set <code>SECURE_PROXY_SSL_HEADER = (\"HTTP_X_FORWARDED_PROTO\", \"https\")</code> if your code builds absolute URLs."),
            ("Use the link",
             "https://k7xq2m.publiclocal.app/admin/",
             "Open it on your phone, give it to a client, or paste it as the callback URL in Google, GitHub or Auth0 OAuth settings. Add <code>--password</code> or <code>--allow-github @my-org</code> for anything you do not want public."),
            ("Watch requests",
             "publiclocal http --host-header localhost --open 8000",
             "The terminal shows every request; the inspector at <code>localhost:4040</code> shows headers and bodies and replays any request. <code>--open</code> opens the link in your browser at once."),
        ],
        gotchas=[
            ("DisallowedHost error", "You started without <code>--host-header localhost</code>, or <code>DEBUG</code> is off. Add the flag, or add <code>.publiclocal.app</code> to <code>ALLOWED_HOSTS</code>."),
            ("CSRF verification failed on a form", "Add the origin to <code>CSRF_TRUSTED_ORIGINS</code> as above. Django 4+ requires the scheme."),
            ("Static files missing", "<code>runserver</code> serves them only with <code>DEBUG = True</code>; the tunnel does not change that."),
        ],
        faq=[
            ("Does this work with Gunicorn or Daphne?", "Yes, point the tunnel at whatever port they listen on. The Host header flag is only needed when the server checks hosts."),
            ("Can I limit who opens it?", "<code>--password</code>, <code>--allow-ip</code> and <code>--allow-github</code> are enforced by the server before anything reaches Django."),
        ],
    ),
    dict(
        slug="rails-expose-localhost",
        provider="Rails",
        title="Expose a Rails dev server with a public HTTPS link",
        description="Share rails server with a public HTTPS URL for webhooks, OAuth and device testing, with config.hosts handled.",
        intro="Rails blocks requests for unknown hosts in development. A PublicLocal link works with one flag and no change to your configuration, and gives you a request inspector with replay for webhook work.",
        steps=[
            ("Start the tunnel with a local Host header",
             "publiclocal http --host-header localhost:3000 3000",
             "Rails sees a host it already allows. If you prefer, add <code>config.hosts << /.*\\.publiclocal\\.app/</code> to <code>config/environments/development.rb</code> and drop the flag."),
            ("Use the link",
             "https://k7xq2m.publiclocal.app",
             "Paste it as a webhook URL (Stripe, GitHub, Twilio), as an OAuth callback, or open it on a phone. The terminal shows each request and the inspector at <code>localhost:4040</code> shows bodies and replays webhooks."),
            ("Keep forms working",
             "config.action_controller.forgery_protection_origin_check = false",
             "Only if you see origin errors in development. Alternatively leave it on and make sure the public URL is what the browser sees, which it is through the tunnel."),
            ("Share safely",
             "publiclocal http --host-header localhost:3000 --allow-github @my-org --expires 2h 3000",
             "GitHub sign-in limits the link to your organisation; <code>--expires</code> closes it on time; <code>--note</code> tells visitors what they are looking at."),
        ],
        gotchas=[
            ("Blocked hosts error page", "Add <code>--host-header localhost:3000</code> or extend <code>config.hosts</code>. The port in the Host header matters for Rails' default list."),
            ("Action Cable does not connect", "Allow the origin: <code>config.action_cable.allowed_request_origins = [/https:\\/\\/.*\\.publiclocal\\.app/]</code>. WebSockets go through the tunnel unchanged."),
            ("Assets load from localhost", "Set <code>config.action_controller.asset_host</code> to nil in development, or build absolute URLs from <code>X-Forwarded-Host</code>."),
        ],
        faq=[
            ("Does Turbo or Hotwire work through the tunnel?", "Yes; WebSockets and streaming responses pass through as they are."),
            ("Can CI expose a Rails app for preview?", "Yes, the GitHub Action starts the tunnel from a job and outputs the link for a pull request comment."),
        ],
    ),
]

HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} – PublicLocal</title>
<meta name="description" content="{description}">
<link rel="canonical" href="https://publiclocal.app/recipes/{slug}">
<meta property="og:type" content="article">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:url" content="https://publiclocal.app/recipes/{slug}">
<meta property="og:image" content="https://publiclocal.app/og.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/style.css">
<script src="https://sevenlytics.com/api/script.js?siteId=6fd9158ea898" defer></script>
<script src="/analytics.js"></script>
<script type="application/ld+json">
{ld}
</script>
</head>
<body>
<header class="top">
  <div class="wrap">
    <a class="brand" href="/"><svg viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#2557e8"/><path d="M9 20a7 7 0 0 1 14 0" stroke="#fff" stroke-width="3" fill="none" stroke-linecap="round"/><circle cx="16" cy="20" r="2.5" fill="#fff"/></svg>PublicLocal</a>
    <nav class="nav" aria-label="Main"><a href="/">Home</a><a href="/docs">Docs</a><a href="/recipes">Recipes</a><a href="/ngrok-alternative">vs ngrok</a><a href="https://github.com/sevenoways/publiclocal">GitHub</a></nav>
  </div>
</header>
<main class="wrap prose">
"""

FOOT = """</main>

<footer>
  <div class="wrap"><div class="fine"><span>© 2026 Sevenoways Innovations · <a href="/">Home</a> · <a href="/terms">Fair use</a> · <a href="mailto:abuse@publiclocal.app">Report abuse</a></span><span><a href="https://github.com/sevenoways/publiclocal">GitHub</a></span></div></div>
</footer>
</body>
</html>
"""


def strip_tags(s):
    import re
    return html.unescape(re.sub(r"<[^>]+>", "", s))


def page(r):
    ld = [
        {"@context": "https://schema.org", "@type": "HowTo", "name": r["title"], "description": r["description"],
         "url": f"https://publiclocal.app/recipes/{r['slug']}", "dateModified": TODAY,
         "author": {"@type": "Organization", "name": "PublicLocal", "url": "https://publiclocal.app/"},
         "tool": [{"@type": "HowToTool", "name": "PublicLocal"}],
         "step": [{"@type": "HowToStep", "name": s[0], "text": strip_tags(s[2])} for s in r["steps"]]},
        {"@context": "https://schema.org", "@type": "FAQPage",
         "mainEntity": [{"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": strip_tags(a)}} for q, a in r["faq"] + r["gotchas"]]},
    ]
    body = [f"  <p class=\"crumbs\"><a href=\"/recipes\">Recipes</a> › {html.escape(r['provider'])}</p>",
            f"  <h1>{html.escape(r['title'])}</h1>",
            f"  <p class=\"lead\">{r['intro']} <span class=\"updated\">Updated {date.today().strftime('%-d %B %Y') if os.name != 'nt' else date.today().strftime('%d %B %Y').lstrip('0')}</span></p>"]
    for i, (name, cmd, text) in enumerate(r["steps"], 1):
        body.append(f"  <h2>{i}. {html.escape(name)}</h2>")
        body.append(f"<pre class=\"block\">{html.escape(cmd)}</pre>")
        body.append(f"  <p>{text}</p>")
    body.append("  <h2>When it does not work</h2>")
    body.append("  <ul>" + "".join(f"<li><strong>{html.escape(q)}.</strong> {a}</li>" for q, a in r["gotchas"]) + "</ul>")
    body.append("  <h2>Questions</h2>")
    for q, a in r["faq"]:
        body.append(f"  <h3>{html.escape(q)}</h3>\n  <p>{a}</p>")
    body.append("  <p>Not installed yet? <code>curl -fsSL https://publiclocal.app/install.sh | sh</code> (or <code>irm https://publiclocal.app/install.ps1 | iex</code> on Windows). Everything above also works on <a href=\"/docs#self-host\">your own server</a>. More: <a href=\"/recipes\">all recipes</a>, <a href=\"/docs\">documentation</a>.</p>")
    return HEAD.format(title=html.escape(r["title"]), description=html.escape(r["description"]), slug=r["slug"],
                       ld=json.dumps(ld, separators=(",", ":"))) + "\n".join(body) + "\n" + FOOT


def index():
    ld = {"@context": "https://schema.org", "@type": "CollectionPage", "name": "PublicLocal recipes",
          "description": "Step-by-step guides for using PublicLocal with Stripe, Shopify, Twilio, Supabase, Django and Rails.",
          "url": "https://publiclocal.app/recipes", "dateModified": TODAY}
    items = "".join(f"<li><a href=\"/recipes/{r['slug']}\">{html.escape(r['title'])}</a><br><span class=\"muted\">{html.escape(r['description'])}</span></li>" for r in RECIPES)
    body = ("  <h1>Recipes</h1>\n  <p class=\"lead\">Short, tested guides for the services people most often point at localhost. Each one is a few commands and the settings to paste.</p>\n"
            f"  <ul class=\"recipes\">{items}</ul>\n  <p>Missing one? <a href=\"https://github.com/sevenoways/publiclocal/issues\">Ask for it</a>.</p>")
    return HEAD.format(title="Recipes: Stripe, Shopify, Twilio, Supabase, Django, Rails", description="Step-by-step guides for using PublicLocal with Stripe, Shopify, Twilio, Supabase, Django and Rails.", slug="", ld=json.dumps(ld, separators=(",", ":"))).replace("/recipes/\"", "/recipes\"") + body + "\n" + FOOT


if __name__ == "__main__":
    for r in RECIPES:
        with open(os.path.join(HERE, r["slug"] + ".html"), "w", encoding="utf-8", newline="\n") as f:
            f.write(page(r))
    with open(os.path.join(HERE, "index.html"), "w", encoding="utf-8", newline="\n") as f:
        f.write(index())
    print("wrote", len(RECIPES), "recipes")
