# Brief

Request as received, in full:

> review and fix the rule 56, there are so many false positive

Nothing else came with it: no capture, no alert sample, no counts, no engine version.
Rule 56 is upstream's `rules/56.syn_flooding.xml` (SYN flooding), mmt-security v1.2.20.
The field context is in issue #48: the rule fires on own-network and tunnel traffic, where many legitimate connections open quickly.
This bundle is a lab reproduction of that case, not field data.
