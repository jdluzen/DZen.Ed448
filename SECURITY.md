# Security status

Only automated review has been performed; there has been no independent
cryptographic audit. Passing vectors does not
establish production suitability or side-channel resistance. Arithmetic uses
fixed-width limbs and fixed schedules for secret multiplication; the managed
runtime does not guarantee constant-time execution or reliable erasure.

Point parsing is intended for public data. Successful curve decoding does not
establish protocol suitability: callers must enforce subgroup, identity,
authentication, key-distribution, and domain-separation requirements.
Ed448 signature verification follows RFC 8032's cofactored equation.

Keep seeds and secret scalars confidential and clear caller-owned buffers.
Do not post secret keys or live exploit material in public issues. Report
suspected vulnerabilities privately to the maintainer using GitHub private
vulnerability reporting when available.
