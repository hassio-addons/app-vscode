"""Let the webviews of code-server work over plain HTTP.

VS Code loads the files of a webview through a service worker. A browser only
has those on a secure page, so on `http://homeassistant.local:8123` every
webview stays empty: the preview of a Markdown file, and the pages of
extensions like Spook.

VS Code can show a webview without a service worker. This makes it do so on a
page that is not secure, and points the addresses of files in the webview
straight at code-server. On a secure page nothing changes.

It stops the build when code-server no longer looks like what it expects.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
from pathlib import Path

BUNDLE = "code/browser/workbench/workbench.js"
PAGE = "workbench/contrib/webview/browser/pre/index.html"

# The hash is for webviews on a host of their own. Those of code-server are on
# the same host, which does not use it.
HASH_CHECK = re.compile(
    r"""throw new Error\("'crypto\.subtle' is not available so webviews """
    r"""will not work\.[^"]*"\)"""
)
WITHOUT_HASH = 'return"insecure"'

SWITCH = "this._options.disableServiceWorker&&("
SWITCH_OVER_HTTP = (
    "(this._options.disableServiceWorker||!globalThis.isSecureContext)&&("
)

PARSED = "const newDocument = new DOMParser().parseFromString(text, 'text/html');\n"
SERVE_FILES = r"""
			// Changed by the app: no service worker, so get files from the server.
			if (!isSecureContext) {
				const root = location.pathname.replace(/\/static\/out\/.*$/, '');
				const files = `${location.origin}${root}/vscode-remote-resource`;
				const direct = (address) => address.replace(
					/https:\/\/(?:vscode-remote|file)(?:\+|%2B)[^\/]*\.vscode-resource\.vscode-cdn\.net(\/[^?#\s"')]*)/gi,
					(_address, path) => `${files}?path=${encodeURIComponent(decodeURIComponent(path))}`);

				for (const name of ['src', 'href', 'poster', 'style']) {
					for (const element of newDocument.querySelectorAll(`[${name}*="vscode-cdn.net"]`)) {
						element.setAttribute(name, direct(element.getAttribute(name)));
					}
				}
				for (const style of newDocument.querySelectorAll('style')) {
					style.textContent = direct(style.textContent);
				}
				for (const policy of newDocument.querySelectorAll('meta[http-equiv="Content-Security-Policy" i]')) {
					policy.setAttribute('content', policy.getAttribute('content')
						.replace(/https:\/\/\*\.vscode-cdn\.net(?:\/[^\s;]*)?/g, files));
				}
			}
"""


def replace_once(text: str, old: str, new: str) -> str:
    """Replace something that has to be there exactly once."""
    if (found := text.count(old)) != 1:
        sys.exit(f"Expected this once in code-server, found it {found} times: {old}")
    return text.replace(old, new)


def script_hash(page: str) -> str:
    """Return the hash of the script in the page, as its policy has it."""
    script = page.split('<script async type="module">', 1)[1].split("</script>", 1)[0]
    digest = hashlib.sha256(script.encode()).digest()
    return f"'sha256-{base64.b64encode(digest).decode()}'"


def main() -> None:
    """Change the two files of code-server that are about this."""
    source = Path(sys.argv[1]) / "lib/vscode/out/vs"

    bundle = (source / BUNDLE).read_text(encoding="utf-8")
    checks = HASH_CHECK.findall(bundle)
    if len(checks) != 1:
        sys.exit(f"Expected one check for a secure page, found {len(checks)}")
    bundle = replace_once(bundle, checks[0], WITHOUT_HASH)
    bundle = replace_once(bundle, SWITCH, SWITCH_OVER_HTTP)
    (source / BUNDLE).write_text(bundle, encoding="utf-8")

    page = (source / PAGE).read_text(encoding="utf-8")
    old_hash = script_hash(page)
    page = replace_once(page, PARSED, PARSED + SERVE_FILES)
    # The page only runs the script that its policy knows.
    page = replace_once(page, old_hash, script_hash(page))
    (source / PAGE).write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
