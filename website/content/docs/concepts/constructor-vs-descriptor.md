---
title: "Constructor and Descriptor"
description: "Why OCM uses two YAML formats for component versions, what each one contains, and how construction turns one into the other."
weight: 3
toc: true
hasMermaid: true
---

You write a **component constructor** to build a component version.
OCM stores a **component descriptor**.
They serve opposite ends of a process.

## The Problem They Solve

When you assemble a software release you have local files, Helm charts, container images in various registries.
You do not know the SHA-256 of a local file until you have read it.
You cannot know what blob path OCM will assign.
You should not have to compute content digests by hand.

The deployer has the opposite problem: they need to know exactly what they are running and where to get it.

The constructor uses the author's vocabulary: local paths, registry references, content to embed.
The descriptor is the verifiable record: digests, storage locations, optional signatures.

## Two Formats, One Pipeline

```mermaid
flowchart LR
    C["Component Constructor"] --> R{"each resource"}
    R -->|"input"| I["read + store\nas local blob"]
    R -->|"access"| A["keep reference\nas given"]
    I --> D["compute digest"]
    A --> D
    D --> CD["Component Descriptor"]
    CD --> Repo[("Component Version\nRepository")]
```

`ocm add cv` reads the constructor, processes each resource, and writes the descriptor into a component version repository (a CTF archive or an OCI registry).
The constructor stays in your source tree; the descriptor lives in the repository.

## The Constructor

A constructor resource carries either `input` or `access`.

**`input`** — here is the content; embed it in the component version:

```yaml
resources:
  - name: config
    type: blob
    input:
      type: File/v1
      path: ./deploy/config.yaml
```

**`access`** — the content already exists somewhere; record a reference:

```yaml
resources:
  - name: image
    type: ociImage
    version: 1.0.0
    access:
      type: OCIImage/v1
      imageReference: ghcr.io/acme/backend:v1.0.0
```

## Construction

For each **`input`** resource, `ocm add cv`:

1. Reads the content from the path or type the input points to.
2. Stores it as a local blob in the target repository.
3. Records a `LocalBlob/v1` access pointing to that blob.
4. Computes the content digest and records it.

For each **`access`** resource, `ocm add cv`:

1. Keeps the access specification as given.
2. Computes the content digest when it supports that access type.
   For unsupported types, the resource is recorded without a digest and a warning is logged.
   See [Reference: Input and Access Types]({{< relref "docs/reference/input-and-access-types.md" >}}) for which access types support digest computation.
   **A component version with resources that have no digest cannot be signed** — `ocm sign` will fail on those resources.

A `digest` field in the constructor is optional.
When you set one and OCM can compute the digest, construction checks the two and fails on a mismatch — the digest works as a content guard: construction will refuse anything that doesn't match.

## The Descriptor

After construction, every resource has only `access`.
The file path is gone. What replaces it: storage location, media type, relation, version, digest.

```yaml
resources:
  - name: config
    type: blob
    relation: local
    version: 1.0.0
    access:
      type: LocalBlob/v1
      localReference: sha256:70a2577d...
      mediaType: text/plain; charset=utf-8
    digest:
      hashAlgorithm: SHA-256
      normalisationAlgorithm: genericBlobDigest/v1   # OCM-internal, set by OCM
      value: 70a2577d7b649574cbbba99a2f2ebdf27904a4abf80c9729923ee67ea8d2d9d8
```

The descriptor adds three fields not present in the constructor:

- **`relation`**: `local` (content lives in the component version) or `external` (content lives outside it).
  `local` for `input` resources, `external` for `access` resources.
- **`version`**: required in the descriptor.
  Defaults to the component version for `input` resources; the constructor requires you to set it on each `access` resource.
- **`digest`**: the content hash, computed and recorded by `ocm add cv`.

The descriptor also carries `signatures`, added after construction.

## Why Signatures Survive Transfer

This split is why signatures survive transfer.

Signing covers the descriptor with location fields stripped out: resource `digest` values are included, `access` fields are not.

`access` is a storage location. `ocm transfer` rewrites it.
`digest` reflects the content, not the location, so it stays the same after transfer.

A producer can:
1. Build with `ocm add cv`.
2. Sign it.
3. Transfer to staging — `access` fields change.
4. Transfer to production — `access` fields change again.
5. The consumer verifies the same signature against the same resource digests.

Keep the constructor in version control.

## Side by Side

| | Constructor | Descriptor |
|---|---|---|
| **Who writes it** | You | `ocm add cv` |
| **Where it lives** | Your source tree | A component version repository |
| **Resource sides** | `input` or `access` | `access` only |
| **Digests** | Optional; checked as a pin when set | Computed and recorded by OCM |
| **Construction directives** | `options` on resources | Not present |
| **Signatures** | Never | One or more, stored alongside |
| **Mutability** | Edit freely | `digest` values fixed; `access` rewrites on transfer |

## Related

- **[Component Identity]({{< relref "docs/concepts/component-identity.md" >}})**: the name, version, and provider you set in the constructor become the descriptor's identity, unchanged.
- **[Signing and Verification]({{< relref "docs/concepts/signing-and-verification-concept.md" >}})**: signatures cover the descriptor, not the constructor. Resource digests are what a signature binds.
- **[Transfer]({{< relref "docs/concepts/transfer-concept.md" >}})**: transfer operates on descriptors. It rewrites `access` fields to point to the new location; digests and signatures stay intact.
- **[Resource Repositories]({{< relref "docs/concepts/resource-repositories.md" >}})**: the `access` field in a descriptor points into a resource repository, where the actual artifact bytes live.
- **[Getting Started: Create a Component Version]({{< relref "docs/getting-started/create-component-version.md" >}})**: build your first component with `ocm add cv`.
- **[Reference: Component Constructor]({{< relref "docs/reference/component-constructor.md" >}})**: full field reference for the constructor format.
- **[Reference: Input and Access Types]({{< relref "docs/reference/input-and-access-types.md" >}})**: all supported `input` and `access` types.
