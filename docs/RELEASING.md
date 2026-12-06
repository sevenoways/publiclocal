# Releasing PublicLocal

One script does the bookkeeping, so nothing goes stale:

```bash
scripts/release.sh 1.6.0        # bumps dates and versions, checks them, commits, tags
git push origin main v1.6.0     # CI, binaries, Docker image, Homebrew, Scoop, winget
```

What it touches:

| Where | What |
|---|---|
| `site/index.html` | "Last updated" footer |
| `site/docs.html` | "Updated … · vX.Y" stamp and `dateModified` |
| `site/ngrok-alternative.html`, `site/recipes/*.html` | `dateModified` in structured data |
| `site/sitemap.xml` | every `lastmod` |
| `vscode/package.json`, `browser-extension/manifest.json` | extension versions |
| `packaging/scoop/publiclocal.json` | version and download URLs |

`scripts/check-release.sh` runs in the Release workflow too, so a tag whose files disagree fails before anything is published.

After the tag: the Release workflow builds binaries, the Docker image, moves the `v1` Action tag, and pushes package-manager manifests when `TAP_GITHUB_TOKEN` is set. Tag `vscode-vX.Y.Z` to publish the VS Code extension (needs `VSCE_PAT`). Deploy the server with the usual install script and copy `site/` into place.

Dependabot opens weekly pull requests for Go modules, GitHub Actions, the extension's npm packages and the Docker base image.
