# Evidence contract v2 relation semantics

v1 remains unchanged. v2 assertions do not upgrade v1 evidence. A relation key binds exactly `predicate`, `subject`, and `object` using the canonical JSON key format. Endpoints must resolve to registered identities of the declared kinds; references must resolve to the relation's source and acquisition and to an observation from its scoped, publishable origin attempt. Verification has a status and method; `VERIFIED` is an assertion, not independent proof of source authority. Consumers must enforce their own trust policy and decision-specific evidence gates.

| Predicate | Subject | Object | Meaning |
| --- | --- | --- | --- |
| finding.affects | finding | component, component_instance, or image | Finding affects the specific object. |
| candidate.corrects | candidate | finding | Candidate corrects this specific finding. |
| candidate.compatible | candidate | component, component_instance, resource, or image | Candidate compatibility with the specific context was verified. |
| candidate.applies_to_image | candidate | image | Candidate is present and effective in the image; compatibility is separate. |
| artifact.previously_used | candidate or resource | component_instance | Prior artifact was used by this exact instance. |
| image.derived_from | image | image | Derived image was built from the specified base. |
| image.supersedes | image | image | Subject image supersedes object image in the verified chronology for the specified tag. |

`artifact.previously_used` and both image relations require `temporal_context.observed_at`; `image.supersedes` additionally requires `temporal_context.tag`. The timestamp is RFC 3339. The assertion and its evidence must establish the claimed meaning; an identity, digest, fixed version, constraint, or arbitrary method label alone is not proof. Unknown, rejected, conflicting, or ambiguous assertions must not be promoted to verified facts.
