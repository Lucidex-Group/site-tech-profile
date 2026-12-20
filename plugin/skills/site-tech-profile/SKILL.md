---
name: site-tech-profile
description: Works out what a website runs (ecommerce platform, analytics, marketing and advertising tags, frameworks, hosting, CDN, email and DNS providers, tracker and account IDs, subdomains) by visiting the site directly, and adds the result to a library artifact that lists every profiled site. Use when the user asks what a site is built with, for a site's tech stack or technology profile, or gives a domain and asks what tools, vendors or trackers it uses.
---

# Site technology profile

Profiles one website by visiting it: a headless browser reads up to five pages, and the site's
DNS, certificate, robots.txt and redirects are read alongside. The evidence is matched against
an open fingerprint set plus this skill's own rules.

`SKILL_DIR` below is the folder this file is in.

## Run it

One command per domain, from the user's working folder:

```bash
uv run --project "$SKILL_DIR" site-tech-profile example.com
```

It accepts a bare domain or a pasted URL. It takes about a minute and prints progress, then a
one-line summary, any notes, and what it wrote. Everything goes into the library folder,
`site-tech-profiles/` under the current folder:

- `<domain>/profile.json`: everything about that site, with the evidence behind each detection
- `<domain>/profile.md`: the same as a readable report
- `<domain>/screenshot.jpg`: a picture of the home page, when it could be read
- `<domain>/thumbnails.json`: small copies of a store's product pictures, when it has a catalog
- `<domain>/gallery-0.json`, `gallery-1.json` and so on: larger copies of those pictures, for the gallery a product opens into
- `library.json`: the list of every site profiled so far, rewritten on each run

Its last lines list the files the library artifact is made of, each as
`served path <- local file`, with a `*` on the ones this run changed.

Options: `--library <folder>` to use another library folder, `--pages <n>` to read more or
fewer pages (default 5, the home page included), `--no-certificate-log` to skip the subdomain
lookup at crt.sh.

Exit status: 0 when at least one page was read, 2 when the site was reached but no page could
be read, 1 for an error such as a domain that does not exist.

### First use on a machine

The command needs `uv`. If it is not installed, tell the user and point them to
https://docs.astral.sh/uv/; do not install it without being asked.

If the command says Chromium could not be started, install it once and run again:

```bash
uv run --project "$SKILL_DIR" playwright install chromium
```

## The library artifact

All profiles are shown by one artifact, titled `Site technology profiles`. Its page,
`assets/profile-library.html` in this skill's folder, holds no data: it loads `library.json`,
shows each site as a card with its picture, and loads a site's profile file when a reader
picks it. The page cannot read those files when opened from disk, so do not offer it as a
local preview.

Which artifact it is, is recorded in `artifact.json` in the library folder
(`{"slug": ..., "url": ...}`). Each person's library is their own: a new artifact starts
private to whoever makes it.

If this session has no tool for publishing an artifact from files, say so, skip the library
step, and report from `profile.md`; the profiles on disk are complete without it.

- **No `artifact.json`:** publish a new artifact from every file the command listed, each at
  its served path, then write `artifact.json` with the slug and URL from the result.
- **`artifact.json` exists:** get that artifact's current version, then republish to it the
  files marked `*`, and `index.html` as well so the page keeps up with the skill. Files of
  other sites stay as they are.

## Then

1. Read the site's `profile.md`. Do not read `profile.json` into context unless a question
   needs the evidence behind one detection.
2. Update the library artifact as above.
3. Tell the user, in this order: what the site is built on (platform, hosting, front end);
   the marketing, analytics and support tools; email and DNS; anything in the notes. Give the
   count of technologies and of pages read. Name the limits that apply (see below) once.
   Give the library's link with `#<slug>` added, the slug being the domain with its dots
   turned to hyphens, so the link opens on that site.

To take a site out of the library, delete its folder, run the command for any site so
`library.json` is rewritten, and republish with that site's `profiles/<domain>.json` and
`profiles/<domain>.jpg` removed.

## Commerce

When a commerce platform is detected, the profile gets a commerce entry and the page a
Commerce tab. What is read depends on the platform, one reader each in `detector/commerce.py`:

- **Shopify:** the store's published catalog (`/products.json`, `/collections.json`) and its
  description (`/meta.json`): products with price range, variants and whether they can be
  bought, collections, vendors, product types, the store's place and currency. These are read
  from the store's `myshopify.com` name first, because a store with its own front end often
  serves them only there. Shopify does not document these addresses, so they may change, and
  a store may refuse them; the entry's notes say so when it does.
- **Any other platform:** a sample of the catalog, read from the product pages the store lists
  in its sitemap (`robots.txt` names it), through the product details each page publishes for
  search engines (schema.org `Product`): name, brand, price, whether it can be bought, pictures.
  A sitemap counts as a product list when a few of its pages describe a product. Up to 200
  pages are read, spread evenly through the list, and the entry says how many the store lists.
  A store with no sitemap, or whose pages describe no product, gets a note and no catalog.

The product table can be sorted by any column and filtered by search, type, vendor and
status. Its pictures are small copies saved by the run, because the page cannot load pictures
from another host; they are saved for the first 600 products. Where the store's image host does not
resize on request, the run makes the copies smaller itself.

Clicking a product's picture opens a gallery of its pictures; its name links to the product on
the store, and so does the gallery.
The gallery shows larger copies, 800 pixels wide, of up to 6 pictures of a product and 1,500
of a store. They are saved in numbered files of about 3 MB, and the page fetches only the
file of the product opened.

It shows published products only: no stock counts, costs or sales. To cover another platform,
add a reader there and a test; do so only when the user asks.

## Contact

Each profile has a Contact section: how the site says its business can be reached. It is read
from the pages already visited, and a contact page is among them whenever the site links
one: email and phone links, email addresses in the text, links to the site's accounts on
social networks, and the organization a page describes for search engines (name, phone,
postal address). Only what the site publishes is kept, each with the page it was found on.
A published address can be a named person's; it is kept as found.

## The opening view

The library opens on every site as a card: its picture, a bar of its mix of technologies, what
it is built on, when it was profiled and, for a store, its product count and price range. The
cards can be searched by site or technology and sorted. A strip names the technologies used
by the most sites; choosing one narrows the cards to the sites that use it. "Compare two
sites" shows the technologies two sites share and those only one of them uses. All of this
comes from `library.json`, which lists each site's technologies with their categories.

## When the site blocks the visit

A page that answers with a bot check or a refusal is marked "not read" and the report says why.
Report that to the user as it is. Do not try another browser profile, a different user agent,
a proxy, or any other way past the check. DNS, certificate, redirect and subdomain findings
are still valid and still reported.

## What this method cannot see

Say these when they bear on what the user asked:

- Only what the site serves today. There is no history of what it ran before.
- Tags that load only after a visitor accepts cookies, logs in or reaches checkout.
- Server-side tools that leave no trace in pages, headers or DNS.
- Which other domains share an account ID. The IDs are listed so the user can search for them.

A detection is a fingerprint match, not a confirmation. The evidence column says what matched;
when a detection looks wrong, check its evidence before repeating it to the user.

## The fingerprint set

The open set is `enthec/webappanalyzer` (GPL-3.0), downloaded at the commit pinned in
`detector/fingerprints.lock.json` and cached under `~/.cache/site-tech-profile/`. It is never
copied into this project. To move the pin to the newest commit:

```bash
uv run --project "$SKILL_DIR" site-tech-profile --refresh-fingerprints
```

Run the tests after moving the pin: `uv run --project "$SKILL_DIR" pytest`.

## Our own rules

`detector/rules.json` holds what the open set lacks, in the same format:

- `technologies`: extra technologies, and extra patterns for ones the open set already has
  (ours are added; the open set's fields are kept).
- `suppressed`: rules of the open set known to misfire, each with the reason.
- `verifications`: TXT record keys and the service each proves ownership to.
- `identifiers`: patterns for tracker and account IDs, one capture group each.

The "Hosts contacted" tab lists every other host the pages loaded from. A vendor that appears
there with no detection is a candidate for a new rule. Add one only when the user asks, and only
for a host whose owner is certain; then run the tests.
