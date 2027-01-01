---
title: Self-hosting Solid apps with Docker and HTTPS
date: 2027-01-03
summary: Outline only — draft for Tim's review before publishing.
author: Solid Team
tags: docker, self-hosting, security
status: draft
---

<!-- DRAFT OUTLINE ONLY — DO NOT PUBLISH WITHOUT TIM'S APPROVAL -->

## Outline

- Ahead-of-time `.cwasm` precompilation, Ed25519 package signing with `solid keygen` and BuildKit secrets, and official multi-architecture (`linux/arm64` and `linux/amd64`) Solid Docker images.
- Production-ready Docker Compose configuration: port binding, environment variables, Docker secrets, persistent named volumes via `SOLID_MOUNT`, and Solid fuel/timeout/memory limits.
- Enabling automatic local or production HTTPS with the optional Caddy Compose profile.
