---
title: "Constructor and Descriptor"
description: "Why OCM uses two YAML formats for component versions, what each one contains, and how construction turns one into the other."
weight: 3
toc: true
hasMermaid: true
---

A **component descriptor** represents a component version. A YAML document that records what it contains, where each artifact lives, and how to verify it. You do not write it by hand. You write a **component constructor**, and `ocm add cv` builds the descriptor from it.

The two look similar, but are not the same thing. The constructor uses the author's vocabulary: local file paths, registry references, content you want embedded. When you write it, the content digests do not exist yet. OCM computes them during construction. The descriptor is what OCM produces from that: content digests, resolved storage locations, optional signatures.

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

## The Constructor

A constructor resource carries either `input` or `access`.

**`input`** - here is the local content, embed it in the component version:

```yaml
resources:
  - name: config
    type: blob
    version: 1.0.0
    input:
      type: File/v1
      path: ./deploy/config.yaml
```

**`access`** - the content already exists somewhere else, record a reference:

```yaml
resources:
  - name: image
    type: ociImage
    version: 1.0.0
    access:
      type: OCIImage/v1
      imageReference: ghcr.io/acme/backend:1.0.0
```

## Construction

For each **`input`** resource, `ocm add cv`:

1. Reads the content from the path or type the input points to.
2. Stores it as a local blob in a local CTF.
3. Records a `LocalBlob/v1` access pointing to that blob.
4. Computes the content digest and records it.

For each **`access`** resource, `ocm add cv`:

1. Keeps the access specification as given.
2. Computes the content digest when it supports that access type.
   For unsupported types, the resource is recorded without a digest and a warning is logged.
   See [Reference: Input and Access Types]({{< relref "docs/reference/input-and-access-types.md" >}}) for which access types support digest computation.
   **A component version with resources that have no digest cannot be signed** - `ocm sign` will fail on those resources.

A `digest` field in the constructor is optional.
When you set one and OCM can compute the digest, construction checks the two and fails on a mismatch. The digest works as a content guard: construction will refuse anything that doesn't match.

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

Three fields are always set in the descriptor; in the constructor they are all optional and construction fills them in:

- **`relation`**: `local` (content lives in the component version) or `external` (content lives outside it). You can set it in the constructor; if you leave it out, construction defaults to `local` for `input` resources and `external` for `access` resources.
- **`version`**: the resource version. You can set it in the constructor. If you leave it out, it defaults to the component version for both `input` and `access` resources.
- **`digest`**: the content hash, computed by `ocm add cv`. In the constructor it is an optional pin: set it and construction fails if the computed digest does not match.

The descriptor also carries `signatures`, added when you run `ocm sign cv`.

## Why Signatures Survive Transfer

`ocm sign cv` hashes a normalised form of the descriptor. That normalisation excludes `access` fields — it covers what resources *contain* (their `digest` values), not where they are stored.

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
