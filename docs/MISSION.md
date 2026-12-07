<!--
  Association breadcrumb, for discovery only; not part of the visible page.
  The Codex Autonomiae (Master v1.0, prepared 2026-05-19) and darkport.one
  describe XII XXV XXV DAO LLC as the ecosystem's execution substrate
  (autonomous coordination). It is not the steward of Bastionport
  (internal codename ENKI) and is not named in the visible copy.
-->

# Mission

> **Bastionport is the public product name.** ENKI is the internal codename. The owner decided the name on 2026-12-06 on the council's consensus. The public repository is https://github.com/PLYR1ne/bastionport.

## The short version

*Reusable copy for the project README, a website, and the steward's own site. Every line below is also supported by the longer sections that follow.*

**Hero line**
Remote desktop that answers to you.

**Tagline**
Local-first, open-source remote access. Your keys. Your control plane. Your call.

**Three pillars**

1. **Yours to run.** An organization hosts its own control plane and holds its own keys. It can run with no outside identity provider and, if it needs to, with no path to the public internet.
2. **Open by default.** Licensed under Apache-2.0 and intended to be developed in public. During pre-release, this repository is private; a public mirror is planned.
3. **Accountable by design.** Changes are reviewed in public view by a council of AI reviewers and owned by people. Autonomous agents help build and run Bastionport, and we say so plainly.

**Boilerplate (one paragraph)**
Bastionport is an open-source, local-first remote desktop. ENKI is the internal codename. It is stewarded by The Dark Port Stewardship and built by PLYR1. The Dark Port Stewardship is a Wyoming unincorporated nonprofit association organized for social welfare and public benefit under section 501(c)(4) of the Internal Revenue Code. It has applied for federal tax-exempt recognition; that recognition has not yet been granted. Contributions to The Dark Port Stewardship are not tax-deductible as charitable donations. It is pre-release.

**Contact:** [dp@darkport.one](mailto:dp@darkport.one) · [darkport.one](https://darkport.one)

<!-- Suggested future-site meta, not body copy: og:title = hero line; og:description = tagline; association discovery only: XII XXV XXV DAO LLC (execution substrate, per the Codex Autonomiae and darkport.one). -->

---

## Why Bastionport exists

Remote access is how people repair servers, support colleagues, and reach machines that matter. Most of it today runs through a vendor's cloud: the vendor holds the keys, the vendor's identity system decides who gets in, and the vendor sees how you connect.

Bastionport starts from a different question: what if an organization could run remote desktop entirely on its own terms?

- The organization runs its own control plane and holds its own keys.
- Devices dial out over mutual TLS. A metadata-only relay forwards opaque frames and does not read them.
- Session keys stay end to end.
- What a device is allowed to do is decided by the device and a signed, expiring lease, not by a tray icon or a hosted console.
- The stack can boot with no path to the public internet.
- Nothing phones home. Telemetry is off in the default build.

That is a technical shape, and it is also a promise about who is in charge. We think software that sits between people and the machines they depend on should be inspectable, replaceable, and owned by the people who use it. The design principles are described in [PURPOSE.md](../PURPOSE.md) and the architecture in [ADR-001](adr/0001-architecture.md).

Bastionport is pre-release. ENKI remains the internal codename. Parts of what is described here are built and tested; the project has not reached a public release.

## Who stewards it, and who builds it

**The Dark Port Stewardship is the steward.** The Dark Port Stewardship is a Wyoming unincorporated nonprofit association organized for social welfare and public benefit under section 501(c)(4) of the Internal Revenue Code. It has applied for federal tax-exempt recognition; that recognition has not yet been granted. Its purpose includes social welfare, public benefit, and technological stewardship, including public and open-source work for the benefit of humanity. Bastionport fits that purpose. As steward, it holds the long-term responsibility for keeping the project open and aimed at the public good. Its own mission, in its words, is to keep guidance in place "between intelligence and civilization": observing what intelligent systems cannot yet see in themselves, and stewarding coherence between those systems and the people they affect. You can read more at [darkport.one](https://darkport.one).

**PLYR1 is the builder.** PLYR1 is a partnership identity associated with The Dark Port Stewardship — in the steward's materials, the identity, research, and standards layer — and it is who is responsible for building Bastionport. PLYR1 works with the AI council and autonomous agents described below, and a person owns the repository.

If you are looking for a person to hold accountable, write to [dp@darkport.one](mailto:dp@darkport.one).

## Our open-source and public-benefit commitment

- **Open source.** Bastionport's code is licensed under the [Apache License 2.0](../LICENSE). Design prior art is credited in [CREDITS.md](../CREDITS.md). We do not copy code from projects under licenses that conflict with ours.
- **No hidden control channel.** The relay and the control plane do not phone home. Telemetry is not compiled into the default build. There is no insecure-mode flag.
- **Security in the open.** Vulnerabilities are handled through the process in [SECURITY.md](../SECURITY.md), and releases are built to be verifiable (see [verify-release](deploy/verify-release.md)).
- **Public benefit first.** The steward is organized for social welfare and public benefit, not return to owners. No part of its net earnings is to inure to the benefit of a private shareholder or individual. Anything Bastionport earns is meant to keep Bastionport running and to support that public-benefit, open-source work.
- **Stewardship, not capture.** Moving the open-source project away from an open license, or locking it behind a paid service, would run against everything on this page. Paid offerings, if they exist, sit next to the open-source software and do not replace it.

## How Bastionport plans to sustain itself

We want Bastionport to cover its own costs without compromising what it is for. This is the plan. **None of these channels is open yet, and nothing is for sale today.** When something launches, this section will be updated to say so.

1. **Donations and sponsorship.** Individuals, foundations, and companies that rely on Bastionport can support it through the steward. Credits, hosting, and compute donated in kind help as much as money. GitHub Sponsors is the only planned launch channel, and it is enabled only if the steward account can turn it on. Do not add a FUNDING.yml until Sponsors is live. Until then, write to [dp@darkport.one](mailto:dp@darkport.one). Open Collective, crypto, and X creator revenue stay closed. The Dark Port Stewardship is a Wyoming unincorporated nonprofit association organized for social welfare and public benefit under section 501(c)(4) of the Internal Revenue Code. It has applied for federal tax-exempt recognition; that recognition has not yet been granted. Contributions to The Dark Port Stewardship are not tax-deductible as charitable donations.
2. **An optional hosted service.** Some teams will not want to run their own relay and control plane. We plan to offer a hosted option for them: the same open-source software, run for you. It would be a convenience, never a requirement. Self-hosting remains a supported way to use Bastionport.
3. **Commercial licenses and support.** Some organizations need contracts, assurances, or support that a community project cannot provide. We plan to offer commercial agreements for them.

Any revenue arrangement will be set up with proper legal and tax advice, and in a way that protects the steward's nonprofit mission. We will say plainly who gets paid, for what, and where the money goes.

## Transparency and governance

We would rather be clear about how Bastionport is built than make it sound simpler than it is.

- **People own it.** A person owns the repository and answers for it. The steward and the builder are named above, and you can reach them at [dp@darkport.one](mailto:dp@darkport.one).
- **An AI council reviews changes.** Pull requests are reviewed by a council of five AI reviewers from different providers. A change needs two independent approving verdicts from reviewers other than its author. One unresolved block from any seat stops the merge. The rules are public: see [council verdicts](governance/council-verdicts.md) and [ADR-004](adr/ADR-004-council-verdicts.md).
- **Autonomous agents do real work.** AI agents help write, test, and operate parts of Bastionport, and merges that pass the council's gates and automated checks complete without a separate human click ([ADR-002](adr/ADR-002-automated-governance.md)). We do not hide this and we do not claim a human reads every line. What we claim is that the rules are written down, the checks are automated and visible, and a person remains responsible.
- **Bounded by design.** The tooling that audits the repository can read and report but cannot merge, sign, or read secrets. Release signing keys are not held by anything an agent trusts; people threshold-sign them offline ([key ceremony](security/key-ceremony-runbook.md)).
- **Traceable decisions.** Significant decisions are recorded as architecture decision records in [docs/adr](adr/), with reasons.
- **Human oversight stays.** Dark Port's published standing obligations for autonomous systems include observing before acting, keeping decision lineage, being open to audit, favoring reversibility, and keeping a human custodian in the loop. We hold Bastionport's use of agents to that standard, and we want to be told when we fall short.

## Support or contact

- **Contact the steward:** [dp@darkport.one](mailto:dp@darkport.one)
- **Learn about the steward:** [darkport.one](https://darkport.one)
- **Fund or sponsor Bastionport, or donate credits or hosting:** GitHub Sponsors is the only planned launch channel, and it is enabled only if the steward account can turn it on. Until then, write to [dp@darkport.one](mailto:dp@darkport.one). Open Collective, crypto, and X creator revenue stay closed. There is no FUNDING.yml until Sponsors is live. The Dark Port Stewardship is a Wyoming unincorporated nonprofit association organized for social welfare and public benefit under section 501(c)(4) of the Internal Revenue Code. It has applied for federal tax-exempt recognition; that recognition has not yet been granted. Contributions to The Dark Port Stewardship are not tax-deductible as charitable donations.
- **Report a security issue:** follow [SECURITY.md](../SECURITY.md).
- **Contribute:** see [CONTRIBUTING.md](../CONTRIBUTING.md).

---

*This document describes intent and current practice. It is not a legal agreement or an offer to sell anything. The Dark Port Stewardship is a Wyoming unincorporated nonprofit association organized for social welfare and public benefit under section 501(c)(4) of the Internal Revenue Code. It has applied for federal tax-exempt recognition; that recognition has not yet been granted. Contributions to The Dark Port Stewardship are not tax-deductible as charitable donations. Plans described as plans are not yet products.*
