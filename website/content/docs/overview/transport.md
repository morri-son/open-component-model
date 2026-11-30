---
title: "Transport: Move Software Across Any Boundary"
description: "How OCM moves component versions between registries, organizations, and air-gapped environments — with identity, signatures, and metadata intact."
icon: "🚚"
weight: 5
toc: true
---

Signed and packed. Now it has to move.

Your software needs to travel. From a build registry to a staging registry. From your organization into a partner's environment. From the public internet into a data center that has no connection to the outside world.

At every hop, the same question: did everything arrive? Did anything change?

OCM's transport step is the answer. It moves component versions between repositories — OCI registries, local archives, air-gapped environments — without losing anything that was packed or signed.

## Identity and Location Are Separate

This is the design decision that makes cross-boundary transport work.

A component version has a fixed identity — a name and version that never changes. But where the artifacts are *stored* can change freely. The component descriptor records what artifacts contain (via content digests), not where they're kept. After transfer, the access references update to point at the new location; the digests stay the same.

This is why signatures survive transfer. What gets signed is content identity, not storage location.

## Transfer Patterns

OCM supports four patterns, depending on your infrastructure:

| Pattern | Typical use |
| --- | --- |
| **Registry → Registry** | Mirroring between connected environments, promotion from staging to production |
| **Registry → CTF archive** | Exporting artifacts for air-gapped or offline transport |
| **CTF archive → Registry** | Importing into an isolated environment after physical transfer |
| **CTF archive → CTF archive** | Filtering or repackaging before physical transport |

The same `ocm transfer cv` command covers all four. The source and target determine the pattern.

## The Common Transport Format (CTF)

For environments with no network connectivity, OCM provides the **CTF archive** — a portable, filesystem-based repository that holds one or more component versions with all their local artifacts embedded.

Export to a CTF on the connected side. Physically move the file — USB drive, `scp` over a one-way transfer, shared storage. Import on the other side.

```bash
# Export to CTF (--recursive includes referenced components)
ocm transfer cv --recursive \
  ghcr.io/acme//acme.org/webshop:1.0.0 \
  ctf::./transport.ctf

# Import from CTF into the target registry
ocm transfer cv --recursive \
  ctf::./transport.ctf//acme.org/webshop:1.0.0 \
  airgap-registry.internal
```

A CTF archive is a fully functional OCM repository. You can inspect component versions, verify signatures, and download resources directly from it — without importing into a registry first.

## Signatures Travel Intact

Signatures are stored inside the component descriptor. When the descriptor is transferred, the signatures come with it. After import into the target registry, verification uses the same public key and succeeds — even if the component has crossed multiple boundaries.

If the component descriptor was modified in transit, or a resource's content no longer matches its recorded digest, verification at the destination fails.

## Resources: By Reference or By Value

By default, `ocm transfer cv` copies **local blobs** (resources embedded in the component during packing) by value. Resources that are external references — an OCI image at its original registry address — stay at their original location unless you add a local blob uploader configuration.

For air-gapped scenarios, the local blob uploader configuration tells transfer to pull external resources and embed them in the target. The result is a fully self-contained copy: the target environment needs no network access to the original registries.

## Localization

After transfer, the component descriptor points to the new storage locations. But deployment manifests embedded inside a Helm chart may still reference the old registry addresses — OCM can't rewrite them without breaking their content digests.

[Localization]({{< relref "docs/concepts/transfer-concept.md#localization" >}}) handles this at deploy time. The OCM controller reads the actual artifact locations from the component descriptor and publishes them for Flux, kro, and other deployment tools — bypassing any stale addresses baked into the manifests.

## Go Deeper

**Hands-on:**

- [Transfer Component Versions]({{< relref "docs/guides/transfer/transfer-component-versions.md" >}}) — the standard `ocm transfer cv` workflow
- [Transfer Across an Air Gap]({{< relref "docs/guides/transfer/air-gap-transfer.md" >}}) — step-by-step for disconnected environments

**Concepts:**

- [Transfer and Transport]({{< relref "docs/concepts/transfer-concept.md" >}}) — the full transfer model: resource handling, CTF, localization, signatures

**All transport scenarios:**

- [Transport Guides]({{< relref "docs/guides/transfer/_index.md" >}}) — air gaps, vendor registries, uploaders, HTTP, Artifactory, Nexus
