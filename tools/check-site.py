"""Check links and metadata after Zola renders the Pages build."""

import json
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit
from xml.etree import ElementTree

SITE = Path(__file__).resolve().parents[1] / "site"
PUBLIC = SITE / "public"
PUBLIC_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "python/README.md",
    "deploy/helm/agentplane/README.md",
    "tla/README.md",
    "site/static/llms.txt",
)
BASE = (
    re.search(
        r'^base_url = "([^"]+)"', (SITE / "config.toml").read_text(), re.MULTILINE
    )[1]
    + "/"
)


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.path = path
        self.ids = set()
        self.links = []
        self.canonical = None
        self.meta = {}
        self.headings = 0
        self.title = ""
        self.graph = []
        self.capture = None
        self.feed(path.read_text(encoding="utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            if attrs["id"] in self.ids:
                raise SystemExit(f"{self.path} contains duplicate ID {attrs['id']}")
            self.ids.add(attrs["id"])
        if tag in ("a", "link", "img", "source", "script", "use"):
            for name in ("href", "src"):
                if attrs.get(name):
                    self.links.append(attrs[name])
            if attrs.get("srcset"):
                for source in attrs["srcset"].split(","):
                    if source.strip():
                        self.links.append(source.split()[0])
        if tag == "h1":
            self.headings += 1
        if tag == "title" and not self.title:
            self.capture = "title"
        if tag == "meta":
            self.meta[attrs.get("name") or attrs.get("property")] = attrs.get("content")
        if tag == "link" and attrs.get("rel") == "canonical":
            self.canonical = attrs["href"]
        if tag == "script" and attrs.get("type") == "application/ld+json":
            self.capture = "json"

    def handle_data(self, data):
        if self.capture == "title":
            self.title += data
        elif self.capture == "json":
            self.graph.extend(json.loads(data)["@graph"])

    def handle_endtag(self, tag):
        if tag in ("title", "script"):
            self.capture = None


def main():
    urls = {
        node.text
        for node in ElementTree.parse(PUBLIC / "sitemap.xml").iterfind(".//{*}loc")
    }
    indexed = {
        row["url"] for row in json.loads((PUBLIC / "search_index.en.json").read_text())
    }
    if not urls or urls != indexed:
        raise SystemExit(f"Sitemap and search index differ: {urls ^ indexed}")

    pages = {url: Page(PUBLIC / url.removeprefix(BASE) / "index.html") for url in urls}
    errors = []
    titles = set()
    for url, page in pages.items():
        if page.canonical != url or page.meta.get("og:url") != url:
            errors.append(f"{url} has inconsistent canonical or social URLs")
        for key in ("og:image", "twitter:image"):
            if page.meta.get(key):
                page.links.append(page.meta[key])
            else:
                errors.append(f"{url} lacks {key}")
        if (
            page.headings != 1
            or not page.title
            or page.title in titles
            or not page.meta.get("description")
        ):
            errors.append(f"{url} needs one h1, a unique title and a description")
        titles.add(page.title)
        expected = (
            "WebPage"
            if url == BASE
            else "CollectionPage"
            if url == BASE + "docs/"
            else "TechArticle"
        )
        if not any(
            item["@type"] == expected and item["url"] == url for item in page.graph
        ):
            errors.append(f"{url} lacks matching {expected} data")

    missing = Page(PUBLIC / "404.html")
    if missing.canonical or missing.meta.get("robots") != "noindex":
        errors.append("404 must be noindex and have no canonical URL")
    pages[BASE + "404.html"] = missing
    links = {url: page.links for url, page in pages.items()}
    # Zola checks links in Markdown, but cannot see incoming deep links.
    for path in PUBLIC_DOCS:
        content = (SITE.parent / path).read_text(encoding="utf-8")
        links[path] = re.findall(r"\]\((" + re.escape(BASE) + r"[^\s)]*)\)", content)
    for url, targets in links.items():
        for link in targets:
            target = urlsplit(urljoin(url, link))
            if target.netloc != urlsplit(BASE).netloc:
                continue
            address = target._replace(fragment="", query="").geturl()
            if address in pages:
                if (
                    target.fragment
                    and unquote(target.fragment) not in pages[address].ids
                ):
                    errors.append(f"{url} links to missing anchor {link}")
            elif (
                not address.startswith(BASE)
                or not (PUBLIC / address.removeprefix(BASE)).is_file()
            ):
                errors.append(f"{url} links to missing file {link}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Checked {len(urls)} indexed pages, 404, metadata and local links")


if __name__ == "__main__":
    main()
