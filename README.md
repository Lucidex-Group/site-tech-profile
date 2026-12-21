# Site technology profile

A skill for Claude that works out what a website runs. Give it a domain; it visits the
site in a browser, reads the site's DNS, certificate and robots.txt, and tells you what
it found, with the evidence for each finding. Every site you profile joins a library
page of your own that you can search, sort and compare.

Web page: https://lucidex-group.github.io/site-tech-profile/

## What a profile holds

- **Technologies:** ecommerce platform, analytics, advertising and marketing tags,
  frameworks, hosting and CDN, each with what matched and how sure the match is.
- **Commerce:** for a store, its catalog. The whole published catalog of a Shopify
  store; a sample of product pages on any other platform. With pictures and a gallery.
- **Contact:** the emails, phone numbers, postal addresses and social accounts the
  site publishes.
- **Trackers and IDs:** tracker and account identifiers found in the pages.
- **Email and DNS:** mail provider, DNS provider, and the services the domain has
  proved ownership to.
- **Hosting, security, subdomains, hosts contacted,** and a note of what could not be read.

## What you need

- [Claude Code](https://claude.com/claude-code), in the desktop app or a terminal.
  The profiler runs on your computer, so Claude in a browser alone cannot run it.
- [uv](https://docs.astral.sh/uv/), which installs Python and the packages the skill
  uses the first time it runs.
- For the library page: Claude's artifact tools. Without them you still get every
  profile as files, with a readable report.

## Install

In Claude Code:

```text
/plugin marketplace add Lucidex-Group/site-tech-profile
```

```text
/plugin install site-tech-profile@lucidex-site-tech-profile
```

Or download the repository and copy `plugin/skills/site-tech-profile` into
`~/.claude/skills/`.

## Use

Ask Claude, in the folder where you want your profiles kept:

```text
profile example.com
```

The first run on a machine downloads a browser and the fingerprint list, and takes a
few minutes. After that a site takes about a minute.

## Where your profiles go

Into `site-tech-profiles/` in the folder you are working in: one folder per site, with
the profile as data (`profile.json`), as a readable report (`profile.md`), and a picture
of the home page. The library page is a private artifact in your own Claude account.
Nothing is sent to this project or its authors.

## What it reads, and what it does not

It reads only what a site serves to any visitor: its pages, its public DNS records, its
certificate, and the public certificate log. It does not log in anywhere. When a site
answers with a bot check or a refusal, the skill reports the page as not read and goes
no further.

A detection is a fingerprint match, not a confirmation. It cannot see tools that leave
no trace in pages, headers or DNS, or tags that load only after a visitor accepts
cookies or logs in.

## Development

```bash
cd plugin/skills/site-tech-profile
```

```bash
uv run pytest
```

`docs/` is the project's web page. `explore/index.html` is the same content as
a Claude artifact page, which takes its pictures from `docs/images/`.

## License

MIT; see [LICENSE](LICENSE). The technology fingerprints are a separate GPL-3.0 work
that the skill downloads when it runs; see [THIRD-PARTY.md](THIRD-PARTY.md).
