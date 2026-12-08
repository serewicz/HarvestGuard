# Why quantum readiness now

Post-quantum planning is time-sensitive for two reasons: encrypted data captured
today can be decrypted later, and published government timelines set dated
transition points. This page summarizes those sources, with each source linked
where it is cited, and states where HarvestGuard's inventory fits.

## The threat

In a harvest-now-decrypt-later (HNDL) attack, an adversary captures encrypted
data now and decrypts it once a cryptographically relevant quantum computer
exists. Shor's algorithm lets such a machine break the public-key
cryptography in wide use today, including RSA, elliptic-curve cryptography and
finite-field Diffie-Hellman. Data with a long confidentiality life is exposed
first, because it may still be sensitive when that machine arrives
([Mosca, "Cybersecurity in an era with quantum computers: will we be ready?"](https://eprint.iacr.org/2015/1075)).

## NIST standards

NIST published its first three post-quantum cryptography standards on
2024-08-13:

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), the Module-Lattice-Based
  Key-Encapsulation Mechanism Standard (ML-KEM), for key establishment.
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), the Module-Lattice-Based
  Digital Signature Standard (ML-DSA).
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), the Stateless Hash-Based
  Digital Signature Standard (SLH-DSA).

## NIST IR 8547

[NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*](https://csrc.nist.gov/pubs/ir/8547/final)
(final, 2026-10-27; [DOI 10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547))
describes NIST's approach to the transition. NIST will deprecate
quantum-vulnerable public-key cryptography after 2030 and disallow its use under
NIST standards and guidelines after 2035. NIST IR 8547 serves as the technical
framework for the transition; the federal deadlines that bind agencies come from
Executive Order 14412, described under US federal direction below.

## CNSA 2.0

The Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) is the NSA's
suite of quantum-resistant algorithms for national security systems
([NSA CNSA 2.0 advisory, September 2022](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF);
[NSA post-quantum cybersecurity resources](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/)).
The suite lists ML-KEM-1024 for key establishment, ML-DSA-87 for digital
signatures, LMS or XMSS for software and firmware signing, AES-256, and SHA-384
or SHA-512
([NSA CNSA 2.0 and Quantum Computing FAQ, version 2.2, October 2026](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF)).

The September 2022 advisory sets exclusive-use dates by technology class: 2030
for software and firmware signing and for traditional networking equipment, and
2033 for web browsers and servers, cloud services, operating systems and niche
equipment
([NSA CNSA 2.0 advisory, September 2022](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)).

The October 2026 FAQ (version 2.2) states that CNSS Policy 15 requires CNSA 2.0
algorithms in all new national security system acquisitions from 2027-01-01. The
FAQ adds: "By December 31, 2030, all NSS equipment and services that cannot
support CNSA 2.0 must be phased out unless otherwise granted an exception." It
also states that by December 31, 2031, CNSA 2.0 algorithms are mandated for use,
unless otherwise noted
([NSA CNSA 2.0 and Quantum Computing FAQ, version 2.2, October 2026](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF)).

## US federal direction

[OMB Memorandum M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf)
(2022-11-18) directs federal agencies to submit a prioritized inventory of
information systems and assets that contain cryptographic systems vulnerable to
a cryptanalytically relevant quantum computer.

[Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/)
(2026-06-22), section 4(b), directs the OMB Director to issue guidance requiring
each agency to transition its high value assets and high impact systems to
post-quantum cryptography for key establishment by 2030-12-31 and for digital
signatures by 2031-12-31. The
[NIST IR 8547 abstract](https://csrc.nist.gov/pubs/ir/8547/final) names OMB
Memorandum M-26-15, alongside Executive Order 14412, as directing federal
agencies to prioritize the migration of their most sensitive systems.

## Where HarvestGuard fits

HarvestGuard supplies the inventory step. It reports which public-key algorithms
it observed in the scanned files, with the evidence behind each finding. It does
not measure runtime use, crypto-agility, exploitability or business impact, and
it does not determine quantum readiness. Conclusions about readiness, timelines
and priorities need context and human judgment beyond a local evidence scan. See
[PQC readiness starts with inventory](../README.md#pqc-readiness-starts-with-inventory).
