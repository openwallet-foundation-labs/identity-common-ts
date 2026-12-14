---
'dcql': minor
---

`DcqlPresentationResult.fromDcqlPresentation` no longer matches a claims path that selects an array element by its index, such as `['nationalities', 0]`, with an element at a higher index of the presented array. Undisclosed array elements are removed from a presentation, so the element can be at the index or a lower one, but never at a higher one. A presentation whose first nationality is not `DE` but whose second one is no longer satisfies `['nationalities', 0]` with `values: ['DE']`.

The claims of a credential or presentation can give an undisclosed array element as `DcqlNotDisclosed`, which keeps the positions of the other elements. Only the element at the index is then checked. `DcqlClaimValue` is the type of a claim value that can contain it. With the new `strictArrayIndices` option of `fromDcqlPresentation`, only the element at the index is checked in every array, also in one without `DcqlNotDisclosed`, such as an array of which every element was disclosed.
