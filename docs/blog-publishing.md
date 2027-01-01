# Publishing to the Solid Blog

The Solid Blog at `https://solid.grexie.com/blog/` is served directly from a dedicated, private, versioned S3 bucket mounted read-only at `/blog` inside the Solid website WASI Preview 2 component (`solid-storage`).

No AWS credentials, account identifiers, or secret keys are ever stored in this repository. All publishing operations authenticate through **Grexie Vault** using the named identity `solid-blog`, which is scoped exclusively to the Solid blog bucket.

## 1. Authoring format

Write posts in British English (`en-GB`) as Markdown files with YAML frontmatter:

```markdown
---
title: Introducing the Solid quickstart
date: 2027-01-01
summary: Build and run your first Solid app in 5 minutes, with Docker or Solid Hosted.
author: Solid Team
tags: quickstart, getting-started
image: images/introducing-the-solid-quickstart/hero.png
---

Introductory paragraph...
```

- **Required frontmatter:** `title`, `date` (`YYYY-MM-DD`).
- **Optional frontmatter:** `summary`, `author` (defaults to `Solid Team`), `tags` (comma-separated), `image` (relative path inside the bucket; defaults to `/og-image.png`).
- **Images:** place under `images/<slug>/<filename>.<ext>` (`.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.avif`, `.svg`, up to 8 MiB). SVGs are served with `Content-Security-Policy: default-src 'none'; sandbox`.
- **Private files:** `README.txt`, dotfiles (`.draft.md`), `index.json`, and raw `.md` URLs are never publicly accessible.

## 2. Draft review workflow

1. Store unpublished drafts under `blog-drafts/` with `status: draft` in frontmatter and open a pull request for review.
2. Pull request CI runs `node scripts/blog-validate.mjs --check-drafts blog-drafts` without touching any production Grexie Vault credentials.
3. Preview locally by mounting a local directory at `/blog` when running `supervisor.solid` with `solid run`.
4. Before publishing, remove `status: draft` and obtain owner approval.

## 3. Publishing with Grexie Vault

Create a new post (images are uploaded first, then the post with `--if-none-match "*"`, then `index.json` conditionally):

```bash
chmod +x scripts/blog-publish.sh
SOLID_BLOG_BUCKET=<solid-blog-bucket> ./scripts/blog-publish.sh path/to/<slug>.md
```

Update an existing post safely using optimistic ETag locking:

```bash
ETAG=$(vault --identity solid-blog aws s3api head-object \
  --bucket "$SOLID_BLOG_BUCKET" --key "<slug>.md" --query ETag --output text)

SOLID_BLOG_BUCKET=<solid-blog-bucket> \
  ./scripts/blog-publish.sh --update --etag "$ETAG" path/to/<slug>.md
```

Dry-run validation without uploading:

```bash
./scripts/blog-publish.sh --dry-run path/to/<slug>.md
```

## 4. Unpublishing and restoring previous versions

Because S3 Versioning is enabled on the bucket, a standard `delete-object` unpublishes a post by inserting a delete marker while keeping every previous version recoverable:

```bash
vault --identity solid-blog aws s3api delete-object \
  --bucket "$SOLID_BLOG_BUCKET" --key "<slug>.md"
```

After removing a post, regenerate `index.json` without that slug and wait up to 60 seconds (or 300 seconds for `/blog/rss.xml` and `/sitemap.xml`) for edge caches to refresh.

To restore an unpublished or overwritten post, list its object versions and remove the delete marker or copy an earlier `VersionId` back into place:

```bash
vault --identity solid-blog aws s3api list-object-versions \
  --bucket "$SOLID_BLOG_BUCKET" --prefix "<slug>.md"
```

## 5. Credential rotation

To rotate the `solid-blog` credential with zero downtime:

1. Create a replacement access key on the `solid-blog` IAM identity with the exact same single-bucket policy (or update the STS role configuration).
2. Import the replacement credential into Grexie Vault under the `solid-blog` identity via Vault's encrypted import flow.
3. Update the Solid Hosted BYO S3 `/blog` storage mount credentials for the Solid site and verify `GET https://solid.grexie.com/blog/` and `GET https://solid.grexie.com/blog/rss.xml`.
4. Deactivate and delete the old IAM access key and revoke any old Vault leases.
5. Rotate immediately if exposure is ever suspected, and on a regular schedule for any long-lived key.
