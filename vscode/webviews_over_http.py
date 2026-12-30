"""Let the webviews and chats of code-server work over plain HTTP.

VS Code loads the files of a webview through a service worker. A browser only
has those on a secure page, so on `http://homeassistant.local:8123` every
webview stays empty: the preview of a Markdown file, and the pages of
extensions like Spook.

VS Code can show a webview without a service worker. This makes it do so on a
page that is not secure, and points the addresses of files in the webview
straight at code-server.

The hashes of a browser are for secure pages too. VS Code makes them of the MCP
servers, skills and instructions it gives to a chat, so without them that chat
gets none. This makes the hashes itself on a page that is not secure.

On a secure page nothing changes.

Browsers keep the files of code-server for a year, and their address only
changes with its version. So this gives them an address of their own too, or
people who had Studio open before would not get the changed files.

It stops the build when code-server no longer looks like what it expects.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
from pathlib import Path

BUNDLE = "vs/code/browser/workbench/workbench.js"
PAGE = "vs/workbench/contrib/webview/browser/pre/index.html"
SERVER = "server-main.js"

# The hash is for webviews on a host of their own. Those of code-server are on
# the same host, which does not use it.
HASH_CHECK = re.compile(
    r"""throw new Error\("'crypto\.subtle' is not available so webviews """
    r"""will not work\.[^"]*"\)"""
)
WITHOUT_HASH = 'return"insecure"'

# Only the hashes. VS Code looks whether `crypto.subtle` is there to decide how to
# keep sign-ins, so one that can do nothing else would break that.
HASH = re.compile(r"(?<![\w.])crypto\.subtle\.digest\(")
HASH_OVER_HTTP = "digestOverHttp("

SWITCH = "this._options.disableServiceWorker&&("
SWITCH_OVER_HTTP = (
    "(this._options.disableServiceWorker||!globalThis.isSecureContext)&&("
)

# The first part of the address of every file. The server and the browser each
# make it, and have to agree.
ADDRESS = re.compile(r"""(`\$\{(\w+)\.quality\?\?"oss"\}-\$\{\2\.commit\?\?"dev"\})`""")

PARSED = "const newDocument = new DOMParser().parseFromString(text, 'text/html');\n"
SERVE_FILES = r"""
			// Changed by the app: no service worker, so get files from the server.
			if (!isSecureContext) {
				const root = location.pathname.replace(/\/static\/out\/.*$/, '');
				const files = `${location.origin}${root}/vscode-remote-resource`;
				const direct = (address) => address.replace(
					/https:\/\/(?:vscode-remote|file)(?:\+|%2B)[^\/]*\.vscode-resource\.vscode-cdn\.net(\/[^?#\s"')]*)(?:\?[^#\s"')]*)?/gi,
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


def readdress(text: str, mark: str) -> str:
    """Add a mark to the address of the files of code-server."""
    text, found = ADDRESS.subn(rf"\1-{mark}`", text)
    if found != 1:
        sys.exit(f"Expected one address for the files, found {found}")
    return text


def main() -> None:
    """Change the files of code-server that are about this."""
    source = Path(sys.argv[1]) / "lib/vscode/out"

    bundle = (source / BUNDLE).read_text(encoding="utf-8")
    checks = HASH_CHECK.findall(bundle)
    if len(checks) != 1:
        sys.exit(f"Expected one check for a secure page, found {len(checks)}")
    bundle = replace_once(bundle, checks[0], WITHOUT_HASH)
    bundle = replace_once(bundle, SWITCH, SWITCH_OVER_HTTP)

    bundle, hashes = HASH.subn(HASH_OVER_HTTP, bundle)
    if not hashes:
        sys.exit("Expected code-server to make hashes, found none")
    make_hashes = Path(__file__).with_name("digest_over_http.js")
    bundle = make_hashes.read_text(encoding="utf-8") + bundle

    page = (source / PAGE).read_text(encoding="utf-8")
    old_hash = script_hash(page)
    page = replace_once(page, PARSED, PARSED + SERVE_FILES)
    # The page only runs the script that its policy knows.
    page = replace_once(page, old_hash, script_hash(page))
    (source / PAGE).write_text(page, encoding="utf-8")

    # Made from what is in the files, so it changes whenever they do.
    mark = hashlib.sha256((bundle + page).encode()).hexdigest()[:8]
    (source / BUNDLE).write_text(readdress(bundle, mark), encoding="utf-8")

    server = (source / SERVER).read_text(encoding="utf-8")
    (source / SERVER).write_text(readdress(server, mark), encoding="utf-8")


if __name__ == "__main__":
    main()
