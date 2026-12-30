"""Generates the webhook signature checker pages. Run: python scripts/build-verify.py

One page per provider plus an index. Each page checks a pasted webhook
against its signing secret in the browser (WebCrypto HMAC-SHA256) and says
why it fails. Nothing is sent anywhere, and these pages load no analytics,
because people paste signing secrets into them. The algorithms mirror
internal/client/extras.go, which is what `publiclocal http --verify` runs.
"""
import html
import json
import os
from datetime import date

HERE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site", "verify")
TODAY = date.today().isoformat()
PRETTY = date.today().strftime("%d %B %Y").lstrip("0")

PROVIDERS = [
    dict(
        slug="stripe", name="Stripe", header="Stripe-Signature", secret_hint="whsec_…",
        title="Stripe webhook signature checker",
        description="Paste a Stripe webhook's Stripe-Signature header, raw body and signing secret to see whether the signature verifies, and why it does not.",
        how="Stripe sends <code>Stripe-Signature: t=&lt;timestamp&gt;,v1=&lt;hex&gt;</code>. The signed payload is the timestamp, a dot, and the raw request body. The signature is HMAC-SHA256 of that payload with your endpoint's signing secret (the whole <code>whsec_…</code> string), hex encoded. Stripe rejects timestamps older than about five minutes.",
        fields=["secret", "header", "body"],
        faq=[
            ("Why does my Stripe signature fail only in production?", "Each endpoint has its own secret, and test mode and live mode have separate endpoints. Copy the secret from the endpoint that is actually calling you. Stripe CLI (<code>stripe listen</code>) prints yet another secret."),
            ("Does Express or Next.js break Stripe signatures?", "Yes, if the body is parsed before you verify it. Stripe signs the raw bytes. Use <code>express.raw({type: 'application/json'})</code> on the webhook route, or read the raw body in your framework's way, and pass those bytes to the check."),
            ("What is the v0 signature in the header?", "A legacy scheme Stripe still sends. Only v1 matters; this page and Stripe's libraries ignore v0."),
        ],
    ),
    dict(
        slug="github", name="GitHub", header="X-Hub-Signature-256", secret_hint="the webhook's secret",
        title="GitHub webhook signature checker",
        description="Paste a GitHub webhook's X-Hub-Signature-256 header, raw payload and secret to check the HMAC and find out why it does not match.",
        how="GitHub sends <code>X-Hub-Signature-256: sha256=&lt;hex&gt;</code>. The signature is HMAC-SHA256 of the raw request body with the secret you typed into the webhook's settings, hex encoded. There is no timestamp. The older <code>X-Hub-Signature</code> header is SHA-1 and should not be used.",
        fields=["secret", "header", "body"],
        faq=[
            ("Why does the GitHub signature fail with form-encoded payloads?", "If the webhook's content type is <code>application/x-www-form-urlencoded</code>, the body is <code>payload=&lt;url-encoded JSON&gt;</code> and that whole string is what was signed, not the JSON inside it. Switch the webhook to <code>application/json</code>."),
            ("Can I test without a real push?", "Yes. Open the webhook in the repository settings, pick a recent delivery and press Redeliver. With PublicLocal, select the request in the inspector and press Replay instead."),
        ],
    ),
    dict(
        slug="slack", name="Slack", header="X-Slack-Signature", secret_hint="the app's Signing Secret",
        title="Slack request signature checker",
        description="Paste a Slack request's X-Slack-Signature, X-Slack-Request-Timestamp, raw body and signing secret to check the v0 signature.",
        how="Slack sends <code>X-Slack-Signature: v0=&lt;hex&gt;</code> and <code>X-Slack-Request-Timestamp</code>. The signed base string is <code>v0:&lt;timestamp&gt;:&lt;raw body&gt;</code>, and the signature is HMAC-SHA256 of it with your app's Signing Secret, hex encoded. Requests older than five minutes should be rejected.",
        fields=["secret", "header", "timestamp", "body"],
        faq=[
            ("Is the Signing Secret the same as the bot token or client secret?", "No. It is on the app's Basic Information page under App Credentials, labelled Signing Secret. Tokens and the client secret never verify a request."),
            ("Slash commands fail but events verify. Why?", "Slash commands and interactive payloads are form-encoded. Your framework may decode them before you see the body. Verify the raw bytes, not the re-encoded form."),
        ],
    ),
    dict(
        slug="shopify", name="Shopify", header="X-Shopify-Hmac-Sha256", secret_hint="the app's API secret key",
        title="Shopify webhook HMAC checker",
        description="Paste a Shopify webhook's X-Shopify-Hmac-Sha256 header, raw body and API secret key to check the HMAC and see why it fails.",
        how="Shopify sends <code>X-Shopify-Hmac-Sha256</code> with a base64 value. The signature is HMAC-SHA256 of the raw request body with the app's API secret key (for webhooks created through the admin, the secret shown in Settings → Notifications), base64 encoded. There is no timestamp.",
        fields=["secret", "header", "body"],
        faq=[
            ("Which secret signs Shopify webhooks?", "Webhooks registered by an app are signed with that app's API secret key from the Partner Dashboard. Webhooks created by hand in the store admin are signed with the secret shown at the bottom of Settings → Notifications → Webhooks. They are different."),
            ("The HMAC is right locally but wrong on my server.", "Something between Shopify and your code changed the bytes: a proxy that re-encodes JSON, a framework that pretty-prints, or a body read as text with a changed line ending. Compare the raw body length with Content-Length."),
        ],
    ),
]

CSS = """
.chk { background:var(--surface); border:1px solid var(--line); border-radius:14px; padding:20px 22px; margin:18px 0 26px }
.chk label { display:block; font-weight:600; margin:12px 0 4px; font-size:14px } .chk label small { font-weight:400; color:#5b6475 }
.chk input, .chk textarea { width:100%; font:13px/1.45 ui-monospace,Consolas,monospace; padding:9px 11px; border:1px solid var(--line); border-radius:9px; background:var(--bg); color:inherit }
.chk textarea { min-height:150px; resize:vertical } .chk .row { display:flex; gap:10px; align-items:center } .chk .row input { flex:1 }
.chk .show { font:inherit; font-size:13px; padding:8px 10px; border:1px solid var(--line); border-radius:9px; background:transparent; color:inherit; cursor:pointer }
.chk .actions { margin-top:16px; display:flex; gap:10px; align-items:center; flex-wrap:wrap } .chk .note { color:#5b6475; font-size:13px }
.res { margin-top:18px; padding:14px 16px; border-radius:10px; border:1px solid var(--line); display:none } .res.ok { display:block; border-color:#157a3c; background:rgba(21,122,60,.08) } .res.bad { display:block; border-color:#b42318; background:rgba(180,35,24,.07) }
.res h3 { margin:0 0 6px; font-size:16px } .res ul { margin:8px 0 0 18px } .res code { word-break:break-all }
"""

SCRIPT = r"""
(function(){
  var P=PROVIDER, $=function(id){return document.getElementById(id)};
  var enc=new TextEncoder();
  function hex(buf){return Array.from(new Uint8Array(buf)).map(function(b){return ('0'+b.toString(16)).slice(-2)}).join('')}
  function b64(buf){var s='';new Uint8Array(buf).forEach(function(b){s+=String.fromCharCode(b)});return btoa(s)}
  function hmac(secret,msg){return crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']).then(function(k){return crypto.subtle.sign('HMAC',k,enc.encode(msg))})}
  function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
  function same(a,b){if(a.length!==b.length)return false;var r=0;for(var i=0;i<a.length;i++)r|=a.charCodeAt(i)^b.charCodeAt(i);return r===0}
  // Body variants tried when the exact body does not match, to name the usual cause.
  function variants(body){return [
    ['the body exactly as pasted',body],
    ['the body without its trailing newline',body.replace(/\r?\n$/,'')],
    ['the body with a trailing newline added',body+'\n'],
    ['the body with CRLF line endings turned into LF',body.replace(/\r\n/g,'\n')],
    ['the body with LF line endings turned into CRLF (a textarea cannot hold CRLF, so this is how a CRLF body is tried)',body.replace(/\r?\n/g,'\r\n')],
    ['the body with surrounding whitespace trimmed',body.trim()]
  ]}
  function parseHeader(h){
    h=(h||'').trim();
    if(P==='stripe'){var out={ts:'',sigs:[]};h.split(',').forEach(function(p){var kv=p.trim().split('=');if(kv[0]==='t')out.ts=kv[1]||'';if(kv[0]==='v1'&&kv[1])out.sigs.push(kv[1].toLowerCase())});return out}
    if(P==='github'){var m=/^sha256=([0-9a-f]+)$/i.exec(h);return {sigs:m?[m[1].toLowerCase()]:[]}}
    if(P==='slack'){var m2=/^v0=([0-9a-f]+)$/i.exec(h);return {sigs:m2?[m2[1].toLowerCase()]:[]}}
    return {sigs:h?[h]:[]};
  }
  function signed(ts,body){ if(P==='stripe')return ts+'.'+body; if(P==='slack')return 'v0:'+ts+':'+body; return body }
  function encode(buf){return P==='shopify'?b64(buf):hex(buf)}
  function age(ts){var n=parseInt(ts,10);if(!n)return null;return Math.round(Date.now()/1000-n)}
  function check(){
    var secret=$('secret').value, header=$('header').value, body=$('body').value, ts=$('timestamp')?$('timestamp').value.trim():'';
    var res=$('res'); res.className='res';
    if(!secret||!header||!body){show(false,'Fill in the secret, the header value and the raw body.',[]);return}
    var ph=parseHeader(header);
    if(P==='stripe')ts=ph.ts;
    if(!ph.sigs.length){show(false,'The header value is not in '+NAME+"'s format.",['Expected '+esc(FORMAT)+'.','Paste the header value only, without the header name.']);return}
    if((P==='stripe'||P==='slack')&&!ts){show(false,'No timestamp.',[P==='stripe'?'The Stripe-Signature header should contain t=<unix seconds>.':'Paste the X-Slack-Request-Timestamp value.']);return}
    var vs=variants(body);
    Promise.all(vs.map(function(v){return hmac(secret,signed(ts,v[1])).then(encode)})).then(function(sigs){
      var exact=sigs[0], hit=-1;
      for(var i=0;i<sigs.length&&hit<0;i++){for(var j=0;j<ph.sigs.length;j++){if(same(sigs[i],ph.sigs[j])){hit=i;break}}}
      var a=age(ts), notes=[];
      if(hit===0){
        if(a!==null&&Math.abs(a)>300)notes.push('The timestamp is '+human(a)+' old. '+NAME+' libraries reject anything older than about five minutes, so a replayed or delayed delivery fails even with a correct signature.');
        else if(a!==null)notes.push('Timestamp age: '+human(a)+'. Within tolerance.');
        show(true,'The signature verifies with this secret.',notes.concat(['Computed: <code>'+esc(exact)+'</code>']));return;
      }
      if(hit>0){show(false,'The signature does not match the body as pasted, but it matches '+vs[hit][0]+'.',['Your code is verifying different bytes from the ones '+NAME+' signed. Pass the raw request body to the check, before any parsing, trimming or re-encoding.','Computed for the pasted body: <code>'+esc(exact)+'</code>','Provided: <code>'+esc(ph.sigs[0])+'</code>']);return}
      notes.push('Computed: <code>'+esc(exact)+'</code>'); notes.push('Provided: <code>'+esc(ph.sigs[0])+'</code>');
      notes.push('Wrong secret is the usual cause: '+SECRET_HINT);
      notes.push('If the secret is right, the body is not the raw bytes '+NAME+' sent. JSON that was parsed and serialised again, pretty-printed, or decoded from form encoding will not match. Copy the body from the inspector or from a raw-body log, not from a parsed object.');
      if(P==='stripe'&&!/^whsec_/.test(secret))notes.push('Stripe endpoint secrets start with whsec_. This one does not.');
      if(a!==null&&Math.abs(a)>300)notes.push('The timestamp is also '+human(a)+' old.');
      show(false,'The signature does not verify.',notes);
    }).catch(function(e){show(false,'Could not compute the HMAC: '+esc(e.message),['This page needs a browser with WebCrypto, served over HTTPS.'])});
  }
  function human(s){s=Math.abs(s);if(s<120)return s+' s';if(s<7200)return Math.round(s/60)+' min';if(s<172800)return Math.round(s/3600)+' h';return Math.round(s/86400)+' days'}
  function show(ok,title,notes){var r=$('res');r.className='res '+(ok?'ok':'bad');r.innerHTML='<h3>'+(ok?'✓ ':'✗ ')+esc(title)+'</h3>'+(notes.length?'<ul>'+notes.map(function(n){return '<li>'+n+'</li>'}).join('')+'</ul>':'')}
  $('check').onclick=check;
  $('show').onclick=function(){var s=$('secret');s.type=s.type==='password'?'text':'password';this.textContent=s.type==='password'?'Show':'Hide'};
  ['secret','header','body','timestamp'].forEach(function(id){var el=$(id);if(el)el.addEventListener('keydown',function(e){if((e.ctrlKey||e.metaKey)&&e.key==='Enter')check()})});
})();
"""

FORMATS = {
    "stripe": "t=<unix seconds>,v1=<64 hex characters>",
    "github": "sha256=<64 hex characters>",
    "slack": "v0=<64 hex characters>",
    "shopify": "<44 base64 characters>",
}

HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} – PublicLocal</title>
<meta name="description" content="{description}">
<link rel="canonical" href="https://publiclocal.app/verify{path}">
<meta property="og:type" content="website">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:url" content="https://publiclocal.app/verify{path}">
<meta property="og:image" content="https://publiclocal.app/og.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/style.css">
<style>{css}</style>
<script type="application/ld+json">
{ld}
</script>
</head>
<body>
<header class="top">
  <div class="wrap">
    <a class="brand" href="/"><svg viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#2557e8"/><path d="M9 20a7 7 0 0 1 14 0" stroke="#fff" stroke-width="3" fill="none" stroke-linecap="round"/><circle cx="16" cy="20" r="2.5" fill="#fff"/></svg>PublicLocal</a>
    <nav class="nav" aria-label="Main"><a href="/">Home</a><a href="/docs">Docs</a><a href="/recipes">Recipes</a><a href="/verify">Signature checker</a><a href="https://github.com/sevenoways/publiclocal">GitHub</a></nav>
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


def page(p):
    ld = [
        {"@context": "https://schema.org", "@type": "WebApplication", "name": p["title"], "description": p["description"],
         "url": f"https://publiclocal.app/verify/{p['slug']}", "applicationCategory": "DeveloperApplication", "operatingSystem": "Any",
         "browserRequirements": "Requires JavaScript and WebCrypto", "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
         "dateModified": TODAY, "author": {"@type": "Organization", "name": "PublicLocal", "url": "https://publiclocal.app/"}},
        {"@context": "https://schema.org", "@type": "FAQPage",
         "mainEntity": [{"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": strip_tags(a)}} for q, a in p["faq"]]},
    ]
    n = html.escape(p["name"])
    fields = [f'<label for="secret">Signing secret <small>({html.escape(p["secret_hint"])})</small></label><div class="row"><input id="secret" type="password" autocomplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore spellcheck="false"><button class="show" id="show" type="button">Show</button></div>',
              f'<label for="header">{html.escape(p["header"])} header value</label><input id="header" autocomplete="off" spellcheck="false" placeholder="{html.escape(FORMATS[p["slug"]])}">']
    if "timestamp" in p["fields"]:
        fields.append('<label for="timestamp">X-Slack-Request-Timestamp header value</label><input id="timestamp" autocomplete="off" spellcheck="false" placeholder="unix seconds">')
    fields.append('<label for="body">Raw request body <small>(exactly as received, not re-formatted)</small></label><textarea id="body" spellcheck="false"></textarea>')
    body = [
        f'  <p class="crumbs"><a href="/verify">Signature checker</a> › {n}</p>',
        f'  <h1>{html.escape(p["title"])}</h1>',
        f'  <p class="lead">Paste the header, the raw body and your secret. The page computes the signature the way {n} does and tells you whether it matches, and if not, what most likely went wrong. <span class="updated">Updated {PRETTY}</span></p>',
        f'  <p><strong>Nothing leaves your browser.</strong> The check runs in your browser with WebCrypto. This page loads no analytics, and no request is made when you check; the <a href="https://github.com/sevenoways/publiclocal/blob/main/scripts/build-verify.py">source</a> is public.</p>',
        '  <div class="chk">', *["    " + f for f in fields],
        '    <div class="actions"><button class="btn primary" id="check" type="button">Check signature</button><span class="note">Ctrl+Enter also checks.</span></div>',
        '    <div class="res" id="res" aria-live="polite"></div>',
        '  </div>',
        f'  <h2>How {n} signs webhooks</h2>', f'  <p>{p["how"]}</p>',
        '  <h2>Check every webhook automatically</h2>',
        f'<pre class="block"><span class="dim">$</span> publiclocal http --verify {p["slug"]}:YOUR_SECRET 3000</pre>',
        f'  <p>PublicLocal gives your local server a public HTTPS link and checks each {n} webhook against your secret as it arrives, marking it ✓ or ✗ in the terminal and the inspector. Add <code>--verify-strict</code> to refuse bad signatures with 401 before they reach your code. Open any request in the inspector and press Replay to send it to your handler again. See the <a href="/docs#verify">docs</a>' + (f' and the <a href="/recipes/{p["slug"]}-webhooks-localhost">{n} recipe</a>' if p["slug"] in ("stripe", "shopify") else '') + '.</p>',
        '  <h2>Questions</h2>',
    ]
    for q, a in p["faq"]:
        body.append(f'  <h3>{html.escape(q)}</h3>\n  <p>{a}</p>')
    body.append('  <p>Other providers: ' + ', '.join(f'<a href="/verify/{o["slug"]}">{html.escape(o["name"])}</a>' for o in PROVIDERS if o is not p) + '.</p>')
    body.append(f'<script>var PROVIDER={json.dumps(p["slug"])},NAME={json.dumps(p["name"])},FORMAT={json.dumps(FORMATS[p["slug"]])},SECRET_HINT={json.dumps(strip_tags(p["faq"][0][1]))};{SCRIPT}</script>')
    return HEAD.format(title=html.escape(p["title"]), description=html.escape(p["description"]), path="/" + p["slug"], css=CSS,
                       ld=json.dumps(ld, separators=(",", ":"))) + "\n".join(body) + "\n" + FOOT


def index():
    ld = {"@context": "https://schema.org", "@type": "CollectionPage", "name": "Webhook signature checker",
          "description": "Check Stripe, GitHub, Slack and Shopify webhook signatures in your browser and find out why they fail.",
          "url": "https://publiclocal.app/verify", "dateModified": TODAY}
    items = "".join(f'<li><a href="/verify/{p["slug"]}">{html.escape(p["title"])}</a><br><span class="muted">{html.escape(p["description"])}</span></li>' for p in PROVIDERS)
    body = ('  <h1>Webhook signature checker</h1>\n'
            '  <p class="lead">A signature that fails tells you nothing about why. These pages compute it the way each provider does, in your browser, and name the usual cause: wrong secret, parsed body, old timestamp.</p>\n'
            '  <p><strong>Nothing leaves your browser.</strong> No analytics load on these pages and no request is made when you check.</p>\n'
            f'  <ul class="recipes">{items}</ul>\n'
            '  <h2>Or let the tunnel do it</h2>\n'
            '<pre class="block"><span class="dim">$</span> publiclocal http --verify stripe:whsec_... 3000</pre>\n'
            '  <p>PublicLocal checks every webhook that comes through your public link and marks it in the terminal and the inspector, so a wrong secret and a failing handler are never confused. <a href="/docs#verify">How it works</a>.</p>')
    return HEAD.format(title="Webhook signature checker: Stripe, GitHub, Slack, Shopify", description="Check Stripe, GitHub, Slack and Shopify webhook signatures in your browser and find out why they fail.", path="", css=CSS,
                       ld=json.dumps(ld, separators=(",", ":"))) + body + "\n" + FOOT


if __name__ == "__main__":
    os.makedirs(HERE, exist_ok=True)
    for p in PROVIDERS:
        with open(os.path.join(HERE, p["slug"] + ".html"), "w", encoding="utf-8", newline="\n") as f:
            f.write(page(p))
    with open(os.path.join(HERE, "index.html"), "w", encoding="utf-8", newline="\n") as f:
        f.write(index())
    print("wrote", len(PROVIDERS), "checker pages")
