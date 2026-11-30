---
title: "Deploy: Run Your Software, Anywhere"
description: "How OCM controllers automate verifiable, self-contained deployments to Kubernetes, including day-2 operations in sovereign and air-gapped environments."
icon: "🚀"
weight: 50
toc: true
---

Your component version is packed, signed, and in the target registry. Now it needs to run.

Deployment isn't a first launch. It's also every update, rollback, and config change, often in an environment with no internet access, where staying in control of what runs matters most.

The component version carries everything its lifecycle needs. The controllers handle the rest.

## OCM Controllers: Kubernetes-Native Delivery

The OCM deployment story is built on Kubernetes. The **OCM controllers** are a set of custom resources that form a reconciliation chain: a **Repository** validates that the registry is reachable, a **Component** resolves and verifies the right version, a **Resource** fetches the specific artifact, and a **Deployer** applies it to the cluster. Each step becomes `Ready` before the next one starts. If verification fails at any point, the chain stops. Nothing broken gets applied.

You declare what you want, and the controllers converge toward it. No deployment scripts, no manual version tracking.

## Continuous Reconciliation

The Component controller watches the registry for new versions matching your constraint. When a new version appears, the chain reconciles automatically.

You declare a constraint like `>=1.0.0 <2.0.0` and the controller handles the rest: resolving, verifying, updating. No manual deployment triggers.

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

After transport into the target environment, the controllers handle the rest autonomously. They detect the new component version in the local registry, verify its signature, and reconcile it into the cluster. No manual trigger, no connection back to the source needed.

This covers the full lifecycle: initial deployment, upgrades, config changes, and rollbacks. The same mechanism works whether your environment is air-gapped or connected. For connected environments, the **Replication** controller can mirror new versions from an upstream registry into a local one automatically, so the Component controller always has fresh versions to reconcile.

## Localization

Helm charts and Kubernetes manifests often embed registry addresses from the build environment. The OCM Resource controller resolves the actual current location of each artifact from the component descriptor and publishes it in its `status`. Flux, kro, and Argo CD consume that resolved reference, not the stale address baked into the manifest.

The deployment layer adapts to the local environment. The transferred artifacts stay untouched.

## Go Deeper

**Hands-on:**

- [Deploy a Helm Chart]({{< relref "docs/getting-started/deploy-helm-chart.md" >}}): getting started with OCM-driven Kubernetes deployment
- [Deploy Kubernetes Manifests with the OCM Deployer]({{< relref "docs/guides/deploy/deploy-manifests-with-deployer.md" >}}): the simplest path from a component version to a running workload

**Concepts:**

- [Kubernetes Controllers]({{< relref "docs/concepts/ocm-controllers.md" >}}): full controller architecture, covering Repository, Component, Resource, Deployer, Replication, Discovery
- [Kubernetes Deployer]({{< relref "docs/concepts/kubernetes-deployer.md" >}}): apply semantics, drift detection, and pruning

**All deploy scenarios:**

- [Deploy Guides]({{< relref "docs/guides/deploy/_index.md" >}}): credentials, RBAC, Helm charts, Crossplane, GitOps, signature verification
