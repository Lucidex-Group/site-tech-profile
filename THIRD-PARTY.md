# Third-party work this project uses

Nothing listed here is copied into this repository. Each is fetched on the machine
of the person who runs the skill, under its own license.

## Technology fingerprints

- **What:** [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer), the open
  continuation of Wappalyzer's list of technology fingerprints.
- **License:** GPL-3.0.
- **How it is used:** the skill downloads the list at the commit pinned in
  `plugin/skills/site-tech-profile/detector/fingerprints.lock.json` the first time it
  runs, and keeps it in `~/.cache/site-tech-profile/`. This repository stores only the
  list's name and the pinned commit.
- **In your profiles:** the one-line description beside a technology in a profile comes
  from that list. If you pass a profile on to others, credit the list and its license.

## Python packages

Installed by `uv` when the skill first runs:

| Package | Used for | License |
| --- | --- | --- |
| [Playwright](https://github.com/microsoft/playwright-python) | driving the headless browser | Apache-2.0 |
| [dnspython](https://github.com/rthalley/dnspython) | reading DNS records | ISC |
| [Pillow](https://github.com/python-pillow/Pillow) | making product pictures smaller | MIT-CMU |

## Fonts

The library page loads its typefaces from Google Fonts in the reader's browser.
