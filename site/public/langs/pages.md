# Grexie Pages (`solid build --pages`)

- **Official Site:** [https://pages.grexie.com](https://pages.grexie.com)
- **CLI Flag:** `--pages`
- **Plugin Host:** `pages.solid-plugin` (portable WASI Preview 2 plugin discovered via header-only enumeration at startup, cached on demand as `.csolid` in `tmp`, executed via Wasmtime)
- **Source Format:** GitHub Flavored Markdown (`*.md`), cascading stylesheets (`index.css`, `header.css`, `sidebar.css`, `footer.css`), layout fragments (`header.md`, `sidebar.md`, `footer.md`), taxonomy/author YAML (`/.categories.yml`, `/.tags.yml`, `/.authors.yml`), and supporting static files
- **Runtime Output:** Portable `.solid` HTTP server bundle (`wasi:http/incoming-handler` + embedded read-only `/public` VFS + optional writable/S3 `/content` & `/s3` overlay streaming arbitrary assets while blocking dotfiles)
- **Live Reload & Editing:** `solid run --pages .` watches all files, hot-reloads incrementally, and mounts your local directory read-write at `/content` for live WordPress-style admin bar edits

## Overview

**Grexie Pages** ([pages.grexie.com](https://pages.grexie.com)) turns any directory of GitHub Flavored Markdown files, cascading CSS stylesheets, taxonomy trees, author profiles, and static assets into a single portable, zero-extraction `.solid` web application.

The resulting `.solid` bundle contains a compact WASI Preview 2 HTTP runtime (`wasi:http/incoming-handler`) alongside an embedded read-only VFS (`/public`) holding all rendered pages, raw Markdown (`?raw=1`), stylesheets, and supporting assets. You can serve it locally with `solid run site.solid`, develop with hot reload using `solid run --pages .`, or deploy it straight to **Solid Hosted** (optionally mounting a writable S3 bucket via `solid-storage` at `/content` for live in-browser editing).

## Directory Structure & Routing

```text
my-site/
├── .categories.yml           → hierarchical category tree
├── .tags.yml                 → displayed tags list
├── .authors.yml              → authors (display name, avatar, bio, social profiles)
├── index.md                  → /
├── index.css                 → site CSS (styles / and all pages below)
├── header.md                 → site-wide <header>
├── header.css                → scoped CSS for <header>
├── sidebar.md                → site-wide <aside> sidebar
├── sidebar.css               → scoped CSS for <aside> sidebar
├── footer.md                 → site-wide <footer>
├── footer.css                → scoped CSS for <footer>
├── folder.md                 → /folder/
├── folder2/
│   ├── index.md              → /folder2/
│   ├── index.css             → appended after /index.css for /folder2/ and below
│   └── guide.md              → /folder2/guide/
├── mypage/
│   ├── index.md              → /mypage/
│   ├── footer.md             → replaces /footer.md for /mypage/ and below
│   └── sub.md                → /mypage/sub/ (inherits /mypage/footer.md)
├── engineering/
│   └── wasm.md               → custom header for /engineering/wasm/ category page
├── tags/
│   └── solid.md              → custom header for /tags/solid tag page
└── partials/
    └── disclaimer.md         → included via [import ../../partials/disclaimer.md]
```

| Source File | Rendered Route / Behavior |
| --- | --- |
| `/index.md` | Home page served at `/` |
| `/index.css` | Site-wide CSS styling `/` and all descendant pages |
| `/folder.md` | Rendered as `/folder/` (`/folder` redirects `308` to `/folder/`) |
| `/folder2/index.md` | Rendered as `/folder2/` (`/folder2` redirects `308` to `/folder2/`) |
| `/folder2/index.css` | Dynamically appended after `/index.css` and linked on `/folder2/` and all pages below |
| `/?raw=1`, `/folder/?raw=1` | Serves original raw Markdown as `text/markdown; charset=utf-8` (with `draft`/`groups` enforced) |
| Any other asset (`logo.png`, `app.js`, etc.) | Packaged in the `/public` VFS and served at its relative path |

## Layout Fragments (`header.md`, `sidebar.md`, `footer.md`)

Special layout files customize the site chrome without creating standalone pages:

- `/header.md` renders as `<header class="pages-header">` on `/` and all pages below.
- `/sidebar.md` renders as `<aside class="pages-sidebar">` alongside `<main class="markdown-body">`.
- `/footer.md` renders as `<footer class="pages-footer">` on `/` and all pages below.
- **Subdirectory replacement:** Placing `/mypage/footer.md` replaces `/footer.md` for `/mypage/` and every page beneath `/mypage/`. The exact same replacement rule applies to `header.md` and `sidebar.md`.

### Scoped Chrome Stylesheets

- `/header.css` applies exclusively to `<header class="pages-header">` (wrapped in `@scope (.pages-header)` and cascaded down subdirectories).
- `/sidebar.css` applies exclusively to `<aside class="pages-sidebar">` (wrapped in `@scope (.pages-sidebar)` and cascaded down subdirectories).
- `/footer.css` applies exclusively to `<footer class="pages-footer">` (wrapped in `@scope (.pages-footer)` and cascaded down subdirectories).

## Special Markdown Expansions

Grexie Pages supports full **GitHub Flavored Markdown** (tables, task lists, strikethrough, footnotes, auto-anchored headings, and `> [!NOTE]` / `> [!TIP]` / `> [!IMPORTANT]` / `> [!WARNING]` / `> [!CAUTION]` alerts) plus three special Grexie Pages expansions:

### Social Media Embeds (`![](https://...)`)

Markdown image syntax pointing to YouTube, TikTok, or Instagram automatically expands into responsive embeds (with matching CSP headers emitted by the Pages runtime):

```markdown
<!-- YouTube video or YouTube Shorts -->
![](https://www.youtube.com/watch?v=dQw4w9WgXcQ)
![](https://youtu.be/dQw4w9WgXcQ)
![](https://www.youtube.com/shorts/dQw4w9WgXcQ)

<!-- TikTok video -->
![](https://www.tiktok.com/@solid/video/7123456789012345678)

<!-- Instagram Story, Reel, or Post -->
![](https://www.instagram.com/stories/grexie/1234567890123456789/)
![](https://www.instagram.com/reel/CxExampleCode/)
```

### Site Login Button (`[login]`)

Write `[login]` anywhere in Markdown — commonly inside `/header.md`, `/sidebar.md`, or a landing page — to expand into a styled site login button (`<a class="pages-login-btn" href="/login" data-pages-login="true">Log in</a>`):

```markdown
**My Docs** · [Home](/) · [Guide](/folder/) · [login]
```

### Relative Content Imports (`[import ../../file.md]`)

Include any Markdown or text file from the site tree at the current position using `[import <relative-or-root-path>]`:

```markdown
## Release Notes

[import ../../partials/disclaimer.md]
```

- Paths resolve relative to the importing Markdown file's directory (or from site root when prefixed with `/`), strictly jailed to the site root.
- YAML frontmatter on imported `.md` files is automatically stripped so only body content is inserted.
- Recursive imports and cycle detection are built in; fenced code blocks and inline code spans are never expanded.

## Frontmatter: Metadata, Access Control & Taxonomy

Any `.md` file may start with YAML frontmatter (`---` ... `---`):

```markdown
---
title: Introducing Solid WASI
date: 2026-12-23
author: tim-grexie
draft: false
groups: [engineering, admin]
categories: [engineering/wasm/solid]
tags: [solid, rust]
---

Welcome to the guide.
```

| Key | Behavior |
| --- | --- |
| `title:` | Sets both `<title>` and the page's leading `<h1 class="pages-title">` |
| `date:` | Sets the ISO 8601 publication date (`<time datetime="...">`, `<meta property="article:published_time">`, and newest-first sorting on category/tag/author indexes) |
| `author:` | Associates the page with an author slug from `/.authors.yml`, rendering their avatar, display name, social links, and `<meta name="author">` |
| `draft: true` | Hides the page from public (unauthenticated) view (`404 Not Found`); visible to logged-in users with a `DRAFT` pill in the admin bar |
| `groups:` | List of allowed groups required to view or edit the page (`403 Forbidden` if unauthenticated or missing a matching group) |
| `categories:` | List of category slugs (matching `/.categories.yml`) |
| `tags:` | List of tag slugs (filtered/labeled by `/.tags.yml` when present) |

## Categories, Tags & Authors (`/.categories.yml`, `/.tags.yml`, `/.authors.yml`)

### Category Tree (`/.categories.yml`)

Define hierarchical categories in `/.categories.yml`; each node is automatically served as an index page at `/<tree/slug/of/category>`:

```yaml
engineering:
  title: Engineering
  wasm:
    title: WebAssembly
    solid: Solid Runtime
```

### Displayed Tags (`/.tags.yml`)

Define displayed tags and labels in `/.tags.yml`; tag index pages are served at `/tags/` and `/tags/<tag/slug>`:

```yaml
solid: Solid
rust: Rust
wasip2: WASI Preview 2
```

### Authors (`/.authors.yml`)

Define authors by slug in `/.authors.yml`, including display name, avatar, bio, website, and social profiles (served at `/authors/` and `/authors/<author-slug>`):

```yaml
tim-grexie:
  name: Tim Grexie
  avatar: /images/tim.png
  bio: Creator of Solid and Grexie Pages.
  url: https://grexie.com
  social:
    github: https://github.com/grexie
    x: https://x.com/grexie
    youtube: https://youtube.com/@grexie
```

### Custom Category, Tag & Author Page Headers

Add a custom Markdown header/intro to any category, tag, or author index page by placing a Markdown file at its route path:

- Category header: `/<tree/slug/of/category>.md` (e.g. `/engineering/wasm.md`)
- Tag header: `/tags/<tag/slug>.md` (e.g. `/tags/solid.md`)
- Author header: `/authors/<author-slug>.md` (e.g. `/authors/tim-grexie.md`)

The Markdown content is rendered directly above the Subcategories / Pages listing (supporting `[import ...]`, social embeds, `title:`, `draft:`, and `groups:`), and can be edited live from the logged-in admin bar.

## Logged-In Admin Bar & Live Editor

When a user is authenticated (via `/login` session cookie or `x-pages-user` / `x-pages-groups` reverse-proxy headers), the Grexie Pages runtime injects a **WordPress-style top admin bar**:

- Displays current route, `DRAFT` / `Groups:` status pills, storage mode (`Writable VFS` vs `Read-Only VFS`), and a quick **Edit Page** button.
- The built-in editor provides structured controls for **Title**, **Date (ISO)**, **Author**, **Categories**, **Tags**, **Allowed Groups**, **Draft**, and the raw **Markdown** source.
- Saving (`POST /_pages/api/save`) writes edits directly to `/content` whenever a writable filesystem, VFS, or S3 bucket (`solid-storage`) is mounted — taking effect immediately without rebuilding the `.solid` bundle.

## CLI Usage

```bash
# Build a self-contained portable .solid HTTP bundle (runtime + VFS)
solid build --pages ./my-site -o my-site.solid

# Serve the built .solid bundle directly
solid run my-site.solid --bind 127.0.0.1:8080

# Live development: watch files, hot-reload, and persist admin edits to local disk
solid run --pages ./my-site --bind 127.0.0.1:8080

# Inspect the embedded VFS files and runtime inside the bundle
solid inspect my-site.solid
```

Learn more at [https://pages.grexie.com](https://pages.grexie.com).
