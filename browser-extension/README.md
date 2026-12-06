# PublicLocal browser extension

Share the local site in your current tab as a public HTTPS link, in one click. Works in Chrome, Edge, Brave and Firefox.

It talks to a small local service, so it never needs your account or any cloud: run

```
publiclocal agent
```

in a terminal, copy the token it prints into the extension's settings once, and keep that window open while you share. The popup reads the port from a `localhost` tab (or you type one), lets you add a password or a lifetime, and lists the links you have open with Copy, Open and Stop.

## Install from source

- **Chrome, Edge, Brave:** open `chrome://extensions`, turn on Developer mode, choose *Load unpacked* and pick this folder.
- **Firefox:** open `about:debugging#/runtime/this-firefox`, choose *Load Temporary Add-on* and pick `manifest.json`.

## Security

The agent listens on loopback only, requires the token on every call, answers only browser-extension origins (or tools with no Origin), and can only share ports on this computer. Stopping the agent closes every link it opened. The token is kept in the extension's own storage, which other extensions and web pages cannot read; run <code>publiclocal agent --new-token</code> to replace it.
