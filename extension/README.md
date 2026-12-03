# PRIVACYLENS browser extension

Manifest V3 extension that inspects the active tab after you click **Inspect Current Page**. The result is browser-observed metadata: page address, title, origin, resource-timing URLs, and a first-party or third-party origin label. It is not a complete privacy assessment, and a third-party origin is not treated as proof of tracking or personal-data sharing.

A local inspection stays on this device until you click **Sync Snapshot**. Sync sends the page address, title, time, and resource URLs to `http://127.0.0.1:8000` after you sign in. It does not read cookies, page text, forms, or website storage values.

## Permissions

| Permission | Why it is requested |
|---|---|
| `activeTab` | Read the tab you invoked and inject the probe only there. |
| `scripting` | Run the probe in that tab. |
| `storage` | Keep the access and refresh tokens in `chrome.storage.session` until the browser session ends. |
| `http://127.0.0.1:8000/*` | Call the PRIVACYLENS API on that origin only. |

`cookies`, `webRequest`, and website host permissions are not requested. Tokens are not stored in `chrome.storage.local`. Session storage is limited to trusted extension contexts, so a content script cannot read it. This package does not register a content script.

## API origin

Development is `http://127.0.0.1:8000`, declared in `src/shared/api-origin.ts`. The manifest host permission is that origin plus `/*`.

A deployed backend replaces both with one HTTPS origin, for example `https://api.example.com` and host permission `https://api.example.com/*`. The build rejects any other `http` origin, a wildcard host, credentials in the origin, and a host permission that does not match. The extension bundle does not contain an API secret. CORS stays limited to the dashboard origins; the extension uses its host permission instead.

## Build

From the PrivacyLens directory:

```powershell
npm --prefix extension install
npm --prefix extension test
npm --prefix extension run typecheck
npm --prefix extension run build
```

`npm run build` writes `extension/dist/`. Load that folder, not the TypeScript source.

## Load the unpacked extension

1. Open `chrome://extensions`.
2. Turn on **Developer mode**.
3. Choose **Load unpacked**.
4. Select `extension/dist`.
5. Open an `http` or `https` page. Browser pages such as `chrome://` and `about:blank`, and non-HTTP addresses such as `file://`, are rejected.
6. Click the PRIVACYLENS action, then **Inspect Current Page**.

The action click grants temporary access to the active tab. The inspection runs only after the button click.

## Local fixture

The fixture pages under `extension/fixtures/` reference `127.0.0.1` only. Do not point them at a public site.

```powershell
python -m http.server 8765 --bind 127.0.0.1 --directory extension\fixtures
python -m http.server 8766 --bind 127.0.0.1 --directory extension\fixtures
```

Open `http://127.0.0.1:8765/local-page.html`. The second server makes `http://127.0.0.1:8766` a different origin. `empty.html` has no subresources.

To run the local Chrome check:

```powershell
backend\.venv\Scripts\python.exe extension\scripts\browser_check.py
```

Build `extension/dist` first. The script serves the fixture on `127.0.0.1` and does not open a public site. Current branded Chrome ignores `--load-extension`, so the script loads the unpacked folder with Chrome's `Extensions.loadUnpacked` debugging command. `activeTab` is still only granted when Chrome treats the action as a user invocation. When automation cannot produce that grant, the script checks that the popup shows no counts and does not reveal the fixture secret, and it says so. A manual click on the action in `chrome://extensions` is the check that grants `activeTab`.

## Tests

`npm --prefix extension test` covers the manifest, unsupported addresses, origin classification, duplicate resources, secret redaction, empty results, and error text. Those tests do not launch Chrome. The Playwright script is the browser check.

## Limits

- Resource timing shows URLs the page exposed to `performance.getEntriesByType("resource")`. It is not every request Chrome made, and it does not include bodies or headers.
- The probe runs in the page's main world so it can read that buffer. A page can override `performance` or `document.title`. The tab URL used for the page identity comes from Chrome.
- First-party means the same origin (scheme, host, and port). `www` and an apex host are different origins. `127.0.0.1` and `localhost` are different origins. This is not the website scanner's registrable-domain comparison.
- Sensitive query names and token-like query values are replaced with `REDACTED`. Ordinary query parameters are kept. The page title is shown as provided.
- A result stays in the popup until you close it. **Sync Snapshot** is the only action that sends it to the PRIVACYLENS API. Sign-in tokens stay in `chrome.storage.session` and are cleared when the browser session ends or you log out.
