---
title: "Pack: Create Your Software Delivery"
description: "How OCM packing turns scattered build artifacts into a named, versioned, verifiable unit — the foundation for signing, transport, and deployment."
icon: "📦"
weight: 3
toc: true
---

You build a service. The result is a container image in one registry, a Helm chart in another, a configuration file in Git. When it's time to deliver, someone has to know what belongs together, what version matches what, and how to get everything to its destination.

**Packing** is where OCM starts. Before you can sign, transport, or deploy your software, you describe it.

## What a Component Version Is

OCM calls the unit of delivery a **component version**: a named, versioned collection of everything needed to deliver one piece of software.

A component version holds **resources** — the actual deliverables:

- Container images
- Helm charts
- Configuration files and Kubernetes manifests
- Binaries and archives
- Documentation

Each resource carries an **access specification** that says where and how to retrieve it. The whole thing is described in a **component descriptor** — a YAML document that serves as the manifest for the component version.

This descriptor is the foundation. Signing, transport, and deployment all operate on it.

## Why It Matters

Without a unified description, every delivery is implicit. Teams rely on naming conventions, shared knowledge, and documentation that drifts from reality. Artifact versions fall out of sync. Auditors cannot reconstruct what was actually shipped.

A packed component version is a **Software Bill of Delivery (SBoD)**: a complete, machine-readable record of everything that belongs to this release. Add a [signature]({{< relref "sign.md" >}}) and it becomes cryptographically verifiable end to end.

## A Product Is a Graph of Components

Components can reference other components. A product made of a frontend, a backend, and an operator becomes a component graph. The root component references the others; they can reference shared libraries in turn.

When you transfer or deploy the product, the entire graph moves as a unit. No manual coordination of which sub-service belongs at which version.

## How to Create a Component Version

You write a **component constructor** file — a short YAML that lists your artifacts and how to include them. The OCM CLI reads it and builds a component version into an OCI registry or a [CTF archive]({{< relref "docs/concepts/transfer-concept.md#common-transport-format-ctf" >}}).

```yaml
# component-constructor.yaml
components:
  - name: acme.org/webshop
    version: 1.0.0
    provider:
      name: acme.org
    resources:
      - name: backend-image
        type: ociImage
        version: 1.0.0
        access:
          type: OCIImage/v1
          imageReference: ghcr.io/acme/backend:1.0.0
      - name: deploy-chart
        type: helmChart
        input:
          type: Helm/v1
          path: ./chart
```

```bash
ocm add cv
```

You can reference an external artifact (by its registry address) or embed one by value. Embedded resources travel with the component descriptor through every transfer.

## What Packing Gives You Downstream

The component descriptor is what makes the rest of the pipeline work:

- **Signing** can cover every artifact with one operation because their digests are recorded in the descriptor.
- **Transport** knows exactly what to copy and can verify that nothing was missed.
- **Deployment** knows what to fetch, where to find it, and what digest to expect.

Each resource keeps its identity regardless of where it ends up. Move a component from your build registry to a partner's air-gapped environment: the content is the same, the identity is the same, the digests match.

## Go Deeper

**Hands-on:**

- [Create a Component Version]({{< relref "docs/getting-started/create-component-version.md" >}}) — build a component version with the OCM CLI, step by step

**Concepts:**

- [Component Identity]({{< relref "docs/concepts/component-identity.md" >}}) — naming rules, versioning, and the coordinate system
- [The OCM Core Model]({{< relref "docs/overview/core-model.md" >}}) — components, descriptors, and resources explained

**Pack your software:**

- [Pack Guides]({{< relref "docs/guides/pack/_index.md" >}}) — OCI images, Helm charts, SBOMs, Git repositories, multi-component products
