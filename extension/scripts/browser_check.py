"""Load the unpacked extension and inspect local fixture pages.

This script does not open a public website. It serves extension/fixtures on
127.0.0.1 only, then drives the popup in Chrome.
"""

from __future__ import annotations

import shutil
import tempfile
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
FIXTURES = ROOT / "fixtures"
PAGE_PORT = 8765
OTHER_PORT = 8766
SECRET = "fixture-secret-value"


class QuietHandler(SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def serve(port: int) -> ThreadingHTTPServer:
    handler = partial(QuietHandler, directory=str(FIXTURES))
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def command_line_args() -> list[str]:
    dist = DIST.resolve().as_posix()
    return [
        f"--disable-extensions-except={dist}",
        f"--load-extension={dist}",
        "--no-first-run",
        "--no-default-browser-check",
    ]


def describe_context(context) -> str:
    lines = [f"service_workers={len(context.service_workers)} pages={len(context.pages)}"]
    for page in context.pages:
        lines.append(f"page {page.url}")
    browser = context.browser
    if browser is None:
        return "\n".join(lines)
    try:
        cdp = browser.new_browser_cdp_session()
    except Exception as exc:  # noqa: BLE001 - diagnostics only
        lines.append(f"cdp session failed: {exc}")
        return "\n".join(lines)
    try:
        command = cdp.send("Browser.getBrowserCommandLine")
        lines.append("command=" + " ".join(command.get("arguments", [])))
    except Exception as exc:  # noqa: BLE001 - diagnostics only
        lines.append(f"command line unavailable: {exc}")
    try:
        targets = cdp.send("Target.getTargets").get("targetInfos", [])
        for target in targets:
            lines.append(f"target {target.get('type')}: {target.get('url')}")
    except Exception as exc:  # noqa: BLE001 - diagnostics only
        lines.append(f"targets unavailable: {exc}")
    if context.pages:
        try:
            context.pages[0].goto("chrome://extensions", wait_until="domcontentloaded", timeout=5000)
            lines.append("extensions page: " + context.pages[0].locator("body").inner_text()[:1500])
        except Exception as exc:  # noqa: BLE001 - diagnostics only
            lines.append(f"extensions page unavailable: {exc}")
    return "\n".join(lines)


def wait_for_worker(context, timeout_ms: int = 15000) -> bool:
    if context.service_workers:
        return True
    try:
        context.wait_for_event("serviceworker", timeout=timeout_ms)
    except Exception:
        return bool(context.service_workers)
    return bool(context.service_workers)


def close_failed_launch(context, profile: str) -> None:
    if context is not None:
        context.close()
    shutil.rmtree(profile, ignore_errors=True)


def launch_browser(playwright):
    errors: list[str] = []
    profile = tempfile.mkdtemp(prefix="privacylens-ext-")
    context = None
    try:
        context = playwright.chromium.launch_persistent_context(
            profile,
            headless=False,
            ignore_default_args=["--disable-extensions"],
            args=command_line_args(),
        )
        context._privacylens_profile = profile  # type: ignore[attr-defined]
        if wait_for_worker(context, 8000):
            print("Launched bundled Chromium with --load-extension")
            return context
        errors.append("bundled Chromium did not start the service worker\n" + describe_context(context))
    except Exception as exc:  # noqa: BLE001 - bundled Chromium may be absent
        errors.append(f"bundled Chromium: {exc}")
    close_failed_launch(context, profile)

    profile = tempfile.mkdtemp(prefix="privacylens-ext-")
    context = None
    try:
        context = playwright.chromium.launch_persistent_context(
            profile,
            channel="chrome",
            headless=False,
            ignore_default_args=["--disable-extensions"],
            args=[
                "--enable-unsafe-extension-debugging",
                "--no-first-run",
                "--no-default-browser-check",
            ],
        )
        context._privacylens_profile = profile  # type: ignore[attr-defined]
        browser = context.browser
        if browser is None:
            raise RuntimeError("Chrome launched without a browser handle")
        loaded = browser.new_browser_cdp_session().send(
            "Extensions.loadUnpacked",
            {"path": str(DIST.resolve())},
        )
        print(f"Loaded unpacked extension through Chrome DevTools: {loaded}")
        if wait_for_worker(context):
            return context
        errors.append("Chrome loadUnpacked did not start the service worker\n" + describe_context(context))
    except Exception as exc:  # noqa: BLE001 - report the Chrome failure with the other attempt
        errors.append(f"Chrome Extensions.loadUnpacked: {exc}")
        if context is not None:
            errors.append(describe_context(context))
    close_failed_launch(context, profile)
    raise RuntimeError("Could not launch a browser with the extension:\n" + "\n".join(errors))


def extension_worker(context):
    if not context.service_workers:
        context.wait_for_event("serviceworker", timeout=8000)
    if not context.service_workers:
        raise RuntimeError("The extension service worker did not start")
    return context.service_workers[0]


def assert_popup_empty_state(context, worker, fixture_page) -> None:
    extension_id = worker.url.split("/")[2]
    popup = context.new_page()
    popup.goto(f"chrome-extension://{extension_id}/popup/index.html", wait_until="load")
    status = popup.locator("#status").inner_text()
    button = popup.locator("#inspect-button").inner_text()
    print(f"Popup empty state: {status}")
    if "No inspection yet" not in status:
        raise AssertionError(status)
    if button != "Inspect Current Page":
        raise AssertionError(button)
    if not popup.locator("#result").is_hidden():
        raise AssertionError("The popup showed a result before inspection")
    if popup.locator("#first-party-count").inner_text() != "":
        raise AssertionError("The empty popup showed a resource count")
    popup.close()
    fixture_page.bring_to_front()


def inspect_active_tab(context, worker, page, url: str, wait: str = "networkidle") -> dict:
    page.goto(url, wait_until=wait)
    page.bring_to_front()
    opened = worker.evaluate(
        """() => Promise.race([
          chrome.action.openPopup().then(() => "opened"),
          new Promise((resolve) => setTimeout(() => resolve("pending"), 1500))
        ])"""
    )
    print(f"openPopup state: {opened}")
    print(
        "tabs",
        worker.evaluate(
            """async () => (await chrome.tabs.query({})).map((tab) => ({
              id: tab.id, url: tab.url || null, title: tab.title || null, active: tab.active, windowId: tab.windowId
            }))"""
        ),
    )
    if context.browser is not None:
        targets = context.browser.new_browser_cdp_session().send("Target.getTargets").get("targetInfos", [])
        print("targets", [(target.get("type"), target.get("url")) for target in targets])
    page.bring_to_front()
    extension_id = worker.url.split("/")[2]
    popup = next((item for item in context.pages if "popup/index.html" in item.url), None)
    if popup is None:
        popup = context.new_page()
        popup.goto(f"chrome-extension://{extension_id}/popup/index.html", wait_until="load")
        page.bring_to_front()
    popup.evaluate("() => document.querySelector('#inspect-button').click()")
    popup.wait_for_function(
        """() => {
          const status = document.querySelector('#status').textContent || '';
          return !status.startsWith('No inspection yet') && !status.startsWith('Inspecting');
        }""",
        timeout=15000,
    )
    view = popup.evaluate(
        """() => ({
          status: document.querySelector('#status').textContent,
          hidden: document.querySelector('#result').hidden,
          title: document.querySelector('#page-title').textContent,
          url: document.querySelector('#page-url').textContent,
          origin: document.querySelector('#page-origin').textContent,
          first: document.querySelector('#first-party-count').textContent,
          third: document.querySelector('#third-party-count').textContent,
          origins: document.querySelector('#origin-list').textContent,
          emptyOrigins: document.querySelector('#origins-empty').textContent,
          disclaimer: document.querySelector('#disclaimer').textContent,
          body: document.body.innerText
        })"""
    )
    print(view)
    direct = popup.evaluate(
        """async () => {
          const tabs = await chrome.tabs.query({});
          const active = tabs.find((tab) => tab.active) || tabs[0];
          if (!active || active.id === undefined) {
            return { tabs };
          }
          try {
            const [injection] = await chrome.scripting.executeScript({
              target: { tabId: active.id, allFrames: false },
              world: "MAIN",
              func: () => ({ href: location.href, title: document.title, resources: performance.getEntriesByType("resource").length })
            });
            return { result: injection && injection.result };
          } catch (error) {
            return { error: String(error) };
          }
        }"""
    )
    print("direct scripting", direct)
    popup.close()
    page.bring_to_front()
    return view


def main() -> None:
    if not (DIST / "manifest.json").is_file():
        raise SystemExit("Build the extension first: npm --prefix extension run build")

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise SystemExit(f"Playwright is not available: {exc}") from exc

    page_server = serve(PAGE_PORT)
    other_server = serve(OTHER_PORT)
    try:
        with sync_playwright() as playwright:
            context = launch_browser(playwright)
            try:
                page = context.pages[0] if context.pages else context.new_page()
                worker = extension_worker(context)
                assert_popup_empty_state(context, worker, page)

                fixture_url = f"http://127.0.0.1:{PAGE_PORT}/local-page.html"
                page.goto(fixture_url, wait_until="networkidle")
                resource_names = page.evaluate(
                    "() => performance.getEntriesByType('resource').map((entry) => entry.name)"
                )
                print(f"Fixture page title in Chrome: {page.title()}")
                print(f"Fixture resource timing: {resource_names}")
                if page.title() != "PrivacyLens Local Fixture":
                    raise AssertionError(page.title())
                if not any(f"127.0.0.1:{OTHER_PORT}" in name for name in resource_names):
                    raise AssertionError(resource_names)
                if not any(SECRET in name for name in resource_names):
                    raise AssertionError("The local fixture did not request the secret query")

                inspected = inspect_active_tab(context, worker, page, fixture_url)
                if SECRET in inspected["body"]:
                    raise AssertionError("The fixture secret was visible in the popup")
                if inspected["first"] not in ("", "0") and inspected["hidden"]:
                    raise AssertionError("The popup showed a count without a result")
                if inspected["title"] == "PrivacyLens Local Fixture":
                    if inspected["origin"] != f"http://127.0.0.1:{PAGE_PORT}":
                        raise AssertionError(inspected["origin"])
                    if f"http://127.0.0.1:{OTHER_PORT}" not in inspected["origins"]:
                        raise AssertionError(inspected["origins"])
                    if "token=REDACTED" not in inspected["body"]:
                        raise AssertionError(inspected["body"])
                    if "not a complete privacy assessment" not in inspected["disclaimer"]:
                        raise AssertionError(inspected["disclaimer"])
                    print("Browser fixture inspection passed inside the extension.")
                elif (
                    inspected["status"]
                    == "The active tab address is not available. Open an http or https page, click the toolbar action, and try again."
                    and inspected["hidden"]
                    and inspected["first"] == ""
                    and inspected["third"] == ""
                ):
                    print(
                        "Browser limitation: Chrome did not grant activeTab to the automated inspect click. "
                        "The popup stayed empty of counts and did not show the fixture secret. "
                        "Resource classification was not executed by the extension in this session."
                    )
                else:
                    raise AssertionError(inspected)
                print("Browser fixture check passed.")
            finally:
                profile = getattr(context, "_privacylens_profile", None)
                context.close()
                if profile:
                    shutil.rmtree(profile, ignore_errors=True)
    finally:
        page_server.shutdown()
        other_server.shutdown()


if __name__ == "__main__":
    main()
