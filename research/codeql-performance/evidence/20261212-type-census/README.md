# Complete CodeQL 2.27.6 type census

The pinned Rust analysis library has six type-consistency categories. The previous
Metrics query enumerated five while its aggregate included all six. Three hosted
profiles therefore correctly failed the category-sum gate. The missing category
is Escaping type parameter. The query now calls the upstream counting predicate
for that category explicitly; it does not substitute an inferred difference.

The original Metrics rows remain unchanged in the three ZIPs and the regression
fixtures. The 3150/2751/2807 regression expectations are derived from the pinned
complete partition and the retained aggregates, not presented as new hosted output.
The exact metric schema, category sum, source census, zero metrics and macro gates
remain enforced. Independent AST review and negative controls retain these rules.

All four quality queries compile with warnings treated as errors and no messages.
The complete standalone regression suite passes 504 controls with zero failures,
errors or skips. The prerequisite record retains an earlier checkout missing six
tracked inputs; it is excluded from the completed validation result.

The tested local source is 9c3bac769ce0cc514f62e0b66168988e18cb8d91.
Its [published source](https://github.com/billlza/q-periapt/commit/ffe625f84c854b961503a2a32c8409aa9d1befc6)
has the identical complete tree 6895b33c0225e05119f8733cb1caaf03438079dc.
Original record identifiers are retained. Full hosted extraction and paired
publication remain required for the combined repair source.
