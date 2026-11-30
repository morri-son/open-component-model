---
title: "Sign: Prove Your Software Is Trustworthy"
description: "How OCM signing creates an end-to-end trust chain from source to deployment, one signature that covers everything and stays valid across any boundary."
icon: "🔏"
weight: 30
toc: true
---

Your component version is packed. It's ready to leave your build environment.

Before it does, there is one question every recipient will need to answer: **Is this what you shipped?** Not approximately. Not as far as anyone can tell. Exactly.

Signing answers that question with a cryptographic guarantee.

## What OCM Signing Does

OCM signs the **component descriptor**, the manifest that describes your component's contents. The descriptor records a cryptographic digest of every artifact. So when you sign the descriptor, you sign the whole delivery in one operation.

One key property: **signatures are location-independent**. What gets signed is what your artifacts *contain*, not where they're stored. When a component is transferred to a different registry, or moved across an air gap, the access coordinates in the descriptor change, but the content digests don't. The signature stays valid.

You sign once. Recipients verify anywhere.

A component version can carry multiple signatures from different parties. Build signing and release signing can use separate keys. Cross-organizational chains can stack approvals.

## The Trust Chain Covers Dependencies Too

When you sign a component that references other components, OCM embeds digests of those referenced components into the descriptor before signing. The signature then covers the full dependency graph.

Verifying the root component automatically verifies everything it depends on. If a referenced component is swapped or modified, verification fails, even if the root component itself is untouched.

## Sign - Transfer - Verify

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

Signatures travel inside the component descriptor. The public key stays with the recipient, separately from the component. There is no key distribution problem tied to the transport.

## How to Sign

```bash
ocm sign cv \
  --signature my-sig \
  --private-key signing.key \
  ghcr.io/acme//acme.org/webshop:1.0.0
```

OCM supports RSA (default), PEM certificate chains, GPG, and keyless Sigstore. For regulated industries, the signed descriptor is a verifiable record of who signed what and exactly what it contained. See the [Sign Guides]({{< relref "docs/guides/sign/_index.md" >}}) for the method that fits your setup.

## Go Deeper

**Hands-on - pick the method that matches your keys:**

- [Sign with Plain RSA]({{< relref "docs/guides/sign/sign-with-plain-rsa.md" >}}): the default, a key pair
- [Sign with a PEM Certificate Chain]({{< relref "docs/guides/sign/sign-with-pem-certificate-chain.md" >}}): X.509 with an embedded chain
- [Sign with Sigstore (Keyless)]({{< relref "docs/guides/sign/sign-with-sigstore.md" >}}): no key management, OIDC identity

**Concepts:**

- [Signing and Verification]({{< relref "docs/concepts/signing-and-verification-concept.md" >}}): normalization, digest algorithms, recursive references, encoding policies

**All signing methods:**

- [Sign Guides]({{< relref "docs/guides/sign/_index.md" >}}): RSA, PEM certificate chains, GPG, Sigstore
