---
title: "Transport: Move Software Across Any Boundary"
description: "How OCM moves component versions between registries, organizations, and air-gapped environments, with identity, signatures, and metadata intact."
icon: "🚚"
weight: 40
toc: true
---

Signed and packed. Now it has to move.

Your software needs to travel. From a build registry to a staging registry. From your organization into a partner's environment. From the public internet into a data center that has no connection to the outside world.

At every hop, the same question: did everything arrive? Did anything change?

OCM's transport step is the answer. It moves component versions between OCI registries and CTF archives, without losing anything that was packed or signed.

## Identity and Location Are Separate

This is the design decision that makes cross-boundary transport work.

A component version has a fixed identity, a name and version that never changes. But where the artifacts are *stored* can change freely. The component descriptor records what artifacts contain (via content digests), not where they're kept. After transfer, the access references update to point at the new location. The digests stay the same.

Signatures are stored in the component descriptor, so they travel with it. The same public key verifies the component wherever it ends up, even after crossing multiple boundaries. If the descriptor was modified in transit, or a resource no longer matches its recorded digest, verification fails.

## Transfer Patterns

OCM supports four patterns, depending on your infrastructure:

| Pattern | Typical use |
| --- | --- |
| **Registry to Registry** | Mirroring between connected environments, promotion from staging to production |
| **Registry to CTF archive** | Exporting artifacts for air-gapped or offline transport |
| **CTF archive to Registry** | Importing into an isolated environment after physical transfer |
| **CTF archive to CTF archive** | Filtering or repackaging before physical transport |

The same `ocm transfer cv` command covers all four. The source and target determine the pattern.

## The Common Transport Format (CTF)

For environments with no network connectivity, OCM provides the **CTF archive**, a portable, filesystem-based repository that holds one or more component versions with all their local artifacts embedded.

Export to a CTF on the connected side. Physically move the file: USB drive, `scp` over a one-way transfer, or shared storage. Import on the other side.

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

A CTF archive is a fully functional OCM repository. You can inspect component versions, verify signatures, and download resources directly from it, without importing into a registry first.

## Resources: By Reference or By Value

By default, `ocm transfer cv` copies **local blobs** (resources embedded in the component during packing) by value. Resources that are external references, like an OCI image at its original registry address, stay at their original location.

For air-gapped scenarios you need a self-contained copy. A local blob uploader, configured as a short entry in your `.ocmconfig`, tells transfer to pull all external resources into the target as well. See [Transfer Across an Air Gap]({{< relref "docs/guides/transfer/air-gap-transfer.md" >}}) for the exact configuration.

## What Transfer Intentionally Does Not Do

Transfer copies artifacts byte-for-byte to preserve their digests. It does not rewrite deployment manifests embedded inside a Helm chart or Kubernetes manifest, even if those manifests reference the original registry addresses.

That rewriting happens at deploy time, not transfer time. The OCM controller resolves actual artifact locations from the component descriptor at the point of deployment. This keeps the integrity of transferred artifacts intact while letting the deployment layer adapt to the local environment.

## Go Deeper

**Hands-on:**

- [Transfer Component Versions]({{< relref "docs/guides/transfer/transfer-component-versions.md" >}}): the standard `ocm transfer cv` workflow
- [Transfer Across an Air Gap]({{< relref "docs/guides/transfer/air-gap-transfer.md" >}}): step-by-step for disconnected environments

**Concepts:**

- [Transfer and Transport]({{< relref "docs/concepts/transfer-concept.md" >}}): the full transfer model, resource handling, CTF, localization, signatures

**All transport scenarios:**

- [Transport Guides]({{< relref "docs/guides/transfer/_index.md" >}}): air gaps, vendor registries, uploaders, HTTP, Artifactory, Nexus
