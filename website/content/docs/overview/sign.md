---
title: "Sign: Prove Your Software Is Trustworthy"
description: "How OCM signing creates an end-to-end trust chain from source to deployment — one signature that covers everything and stays valid across any boundary."
icon: "🔏"
weight: 4
toc: true
---

Your component version is packed. It's ready to leave your build environment.

Before it does, there is one question every recipient will need to answer: **Is this what you shipped?** Not approximately. Not as far as anyone can tell. Exactly.

Signing answers that question with a cryptographic guarantee.

## What OCM Signing Does

OCM signs the **component descriptor** — the manifest that describes your component's contents. The descriptor records a cryptographic digest of every artifact. So when you sign the descriptor, you sign the whole delivery in one operation.

One key property: **signatures are location-independent**. What gets signed is what your artifacts *contain*, not where they're stored. When a component is transferred to a different registry — or moved across an air gap — the access coordinates in the descriptor change, but the content digests don't. The signature stays valid.

You sign once. Recipients verify anywhere.

## The Trust Chain Covers Dependencies Too

When you sign a component that references other components, OCM embeds digests of those referenced components into the descriptor before signing. The signature then covers the full dependency graph.

Verifying the root component automatically verifies everything it depends on. If a referenced component is swapped or modified, verification fails — even if the root component itself is untouched.

## Sign → Transfer → Verify

```text
Build environment           Transport           Target environment
─────────────────           ─────────           ──────────────────
Pack component version
  ↓
Sign with private key  →  descriptor   →  Verify with public key
  ↓                        + signature       ↓
Signature embedded                       Valid: trusted
in component descriptor                  Invalid: rejected
```

Signatures are part of the component descriptor. They travel with the component through every transfer step. The public key stays with the recipient, separately from the component content — there is no key distribution problem tied to the transport.

## Supported Methods

| Method | Key management | When to use |
| --- | --- | --- |
| **RSA** (default) | Private/public key pair | Standard CI signing; consumer verifies with the public key |
| **PEM certificate chain** | X.509 chain embedded in signature | Consumer trusts a root CA; no separate key distribution |
| **GPG** | OpenPGP keys | Teams already using GPG |
| **Sigstore (keyless)** | No long-lived keys | OIDC identity bound to signature; Fulcio-issued certificate |

## Multiple Signatures

A component version can carry more than one signature. Build signing and release signing can be separate operations, using different keys, different algorithms, and different names. Cross-organizational delivery chains can stack signatures from multiple parties.

Verification checks the signatures you specify. If any named signature fails, the component is rejected.

## In the Lifecycle

Signing sits between packing and transport. Pack first — the signature covers everything the packing step recorded. The signed component descriptor then travels intact through every transfer, unchanged.

For regulated industries, this creates a verifiable record: who signed what and exactly what it contained.

## Go Deeper

**Hands-on — pick the method that matches your keys:**

- [Sign with Plain RSA]({{< relref "docs/guides/sign/sign-with-plain-rsa.md" >}}) — the default; a key pair
- [Sign with a PEM Certificate Chain]({{< relref "docs/guides/sign/sign-with-pem-certificate-chain.md" >}}) — X.509 with an embedded chain
- [Sign with Sigstore (Keyless)]({{< relref "docs/guides/sign/sign-with-sigstore.md" >}}) — no key management; OIDC identity

**Concepts:**

- [Signing and Verification]({{< relref "docs/concepts/signing-and-verification-concept.md" >}}) — normalization, digest algorithms, recursive references, encoding policies

**All signing methods:**

- [Sign Guides]({{< relref "docs/guides/sign/_index.md" >}}) — RSA, PEM certificate chains, GPG, Sigstore
