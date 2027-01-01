Solid Blog S3 Bucket — Authoring Guide for Contributors & AI Agents
===================================================================

This private S3 bucket backs the Solid Blog at:
  https://solid.grexie.com/blog/

It is mounted read-only at `/blog` inside the Solid website WASI Preview 2
component via `solid-storage`.

IMPORTANT SECURITY & VISIBILITY RULES
-------------------------------------
1. This file (`README.txt`, case-insensitive) is NEVER served publicly and NEVER
   appears in the blog index, home page, RSS feed, or `/sitemap.xml`.
2. Dotfiles and dot-directories (any path segment starting with `.`, such as
   `.DS_Store`, `.draft.md`, `images/.hidden.png`) are NEVER served or listed.
3. `index.json` is an internal listing manifest read by the server for O(1)
   index lookups and is NEVER served publicly (HTTP 404).
4. Raw `.md` files are NEVER served directly. Every published blog post is
   rendered strictly as HTML at `/blog/<slug>/`. Requesting `/blog/<slug>.md`
   returns HTTP 404, and `?raw=1` / `Accept: text/markdown` are ignored.

HOW TO CREATE A BLOG POST
-------------------------
1. Choose a clean lowercase URL slug using ASCII letters, digits, hyphens, or
   underscores (max 160 characters), for example:
     introducing-the-solid-quickstart.md

   Once published at the root of this bucket, it is automatically served at:
     https://solid.grexie.com/blog/introducing-the-solid-quickstart/
   and included in:
     - https://solid.grexie.com/blog/ (index, newest first)
     - https://solid.grexie.com/blog/rss.xml (RSS 2.0 feed with full rendered HTML)
     - https://solid.grexie.com/ (the 2 most recent posts appear on the home page)
     - https://solid.grexie.com/sitemap.xml (with `<lastmod>`)

2. Use British English (`en-GB`) and start the file with YAML frontmatter
   containing `title` and `date` (`YYYY-MM-DD`):

   ---
   title: Introducing the Solid quickstart
   date: 2027-01-01
   summary: Build and run your first Solid app in 5 minutes, with Docker or Solid Hosted.
   author: Solid Team
   tags: quickstart, getting-started
   image: images/introducing-the-solid-quickstart/hero.png
   ---

   Introductory paragraph...

   ## Section Heading

   Level-2 (`##`) and level-3 (`###`) headings automatically populate the sticky
   left-sidebar Table of Contents headed by the post title.

   ### Code & Mathematics

   Fenced code blocks are syntax-highlighted server-side in Rust (zero client-side
   JavaScript, strict-CSP safe). Inline mathematics ($a^2 + b^2 = c^2$) and
   display mathematics (`$$...$$`) render server-side to native HTML5 MathML.
   All raw HTML in Markdown is escaped as literal text for XSS safety.

HOW TO ADD IMAGES
-----------------
1. Upload images before the Markdown post, using the convention:
     images/<slug>/<filename>.<ext>
   Allowed extensions (up to 8 MiB each): `.png`, `.jpg`, `.jpeg`, `.webp`,
   `.gif`, `.avif`, `.svg`.
   Note: `.svg` files are served with `Content-Security-Policy: default-src 'none'; sandbox`.
2. Reference images in Markdown using a relative path:
     ![Architecture overview](images/introducing-the-solid-quickstart/diagram.png "Optional figure caption")
   The quoted title automatically becomes a `<figcaption>` beneath the image.
3. If frontmatter `image` is set to a local file in this bucket, its exact byte
   length and MIME type are used for Open Graph, Twitter cards, and RSS 2.0
   `<enclosure>` / `<media:content>`. Otherwise, the Solid default social image
   (`/og-image.png`) is used automatically.

SORTING, DRAFTS & SAFE PUBLISHING
---------------------------------
- Posts are sorted newest-first by frontmatter `date` (`YYYY-MM-DD`, descending),
  breaking ties alphabetically by `slug` ascending.
- Keep unpublished drafts outside the bucket root (for example in `blog-drafts/`
  in the repository) or prefix filenames with a dot (`.draft-slug.md`) until
  ready to publish.
- Always publish through `scripts/blog-publish.sh` using Grexie Vault
  (`--identity solid-blog`) so frontmatter, images, XML/RSS compatibility,
  conditional ETag uploads, and `index.json` updates are verified automatically.
