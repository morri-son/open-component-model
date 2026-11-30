---
title: "Deploy: Run Your Software, Anywhere"
description: "How OCM controllers automate verifiable, self-contained deployments to Kubernetes — including day-2 operations in sovereign and air-gapped environments."
icon: "🚀"
weight: 6
toc: true
---

Your component version is packed, signed, and in the target registry. Now it needs to run.

Deployment isn't a first launch. It's also every update, rollback, and config change — often in an environment with no internet access, where staying in control of what runs matters most.

The component version carries everything its lifecycle needs. The controllers handle the rest.

## OCM Controllers: Kubernetes-Native Delivery

In a Kubernetes cluster, the **OCM controllers** automate component delivery. They are four custom resources that form a reconciliation chain:

```text
Repository → Component → Resource → Deployer
```

Each resource becomes `Ready` before the next one proceeds. If anything fails at any step, the chain stops — nothing broken gets applied to the cluster.

**Repository** verifies that the OCM registry is reachable.

**Component** resolves the component version that matches your semver constraint, and verifies its descriptor and signatures. The resolved version and digest are published in the Component status for downstream objects.

**Resource** selects a specific artifact from the resolved component version. It fetches the descriptor — access information, digest, type — and publishes the actual location for deployment tools to consume.

**Deployer / NamespacedDeployer** downloads the artifact and applies its Kubernetes manifests to the cluster, managing the full lifecycle: create on first apply, update on change, prune resources that are removed from the manifest.

## Continuous Reconciliation

The Component controller continuously watches the registry for new versions matching your constraint. When a new version appears, the chain reconciles automatically.

You declare a constraint — `>=1.0.0 <2.0.0` — and the controller handles the rest: resolving, verifying, updating. No manual deployment triggers.

## Signature Verification Before Anything Runs

The Component resource checks signatures before it becomes `Ready`. If a signature doesn't verify, the component stays in an error state. Nothing downstream deploys.

```yaml
spec:
  verify:
    - name: acme-release-signing
      publicKey:
        secretRef:
          name: acme-signing-key
```

This closes the trust chain end to end: sign at build time in your CI environment, verify at deploy time in every cluster. What was signed is what runs.

## Day-2 Operations Inside the Sovereign Boundary

After transport into an air-gapped environment, the component version is in the local registry. The controllers detect it, verify its signature, and reconcile it into the cluster — no manual trigger, no connection back to the source.

For non-air-gapped environments, the **Replication** controller automates this further: it watches a source Component and mirrors matching versions into a target registry whenever the resolved version changes. Use it to automate promotion between registries or to keep a downstream registry in sync without manual transfers.

## Localization

Helm charts and Kubernetes manifests often embed registry addresses from the original build environment. After transport, those addresses point to a registry the air-gapped cluster cannot reach.

Localization solves this at deploy time. The Resource controller resolves the artifact's current location from the component descriptor and publishes it in its `status`. Flux, kro, and Argo CD consume that resolved reference — not the stale address baked into the manifest.

## Go Deeper

**Hands-on:**

- [Deploy a Helm Chart]({{< relref "docs/getting-started/deploy-helm-chart.md" >}}) — getting started with OCM-driven Kubernetes deployment
- [Deploy Kubernetes Manifests with the OCM Deployer]({{< relref "docs/guides/deploy/deploy-manifests-with-deployer.md" >}}) — the simplest path from a component version to a running workload

**Concepts:**

- [Kubernetes Controllers]({{< relref "docs/concepts/ocm-controllers.md" >}}) — the full controller architecture: Repository, Component, Resource, Deployer, Replication, Discovery
- [Kubernetes Deployer]({{< relref "docs/concepts/kubernetes-deployer.md" >}}) — apply semantics, drift detection, and pruning

**All deploy scenarios:**

- [Deploy Guides]({{< relref "docs/guides/deploy/_index.md" >}}) — credentials, RBAC, Helm charts, Crossplane, GitOps, signature verification
