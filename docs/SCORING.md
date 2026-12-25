# Security score and coverage

The score is a deterministic deduction from the severity values on the
findings. It is not a probability, compliance grade, or certification.

## Formula

The starting score is **95**. WebCheck deliberately reserves five conceptual
points for areas outside its checks, so the displayed maximum is 95 rather
than 100.

For a report with a passing Availability finding:

```text
score = max(0, 95 - sum(deduction for every finding))
```

| Finding severity | Deduction per finding |
| --- | ---: |
| Critical | 60 |
| High | 35 |
| Medium | 15 |
| Low | 4 |
| Informational | 0 |

Every finding is counted independently. The calculation does not group by
category, title, state, or finding ID, and repeated findings each deduct
again. A `pass` finding still contributes according to its severity, though
built-in passing checks are generally Informational. Informational findings
do not deduct.

The current built-in checks do not emit Critical findings. Critical is part of
the shared severity model and has a 60-point deduction if a finding with that
severity is supplied to the scoring function.

## Score availability and boundaries

The score is `null` unless at least one finding has both:

- `title` equal to `Availability`
- `state` equal to `pass`

This gate applies regardless of the other findings. A failed or incomplete
main request is therefore **Unrated**, not zero. When it is rated, the score
is an integer from 0 through 95. Deductions are summed first and the result is
clamped at zero; there is no separate upper clamp because the starting value
is 95 and deductions cannot be negative.

## Examples

**One High, one Medium, and three Low findings:**

```text
95 - 35 - 15 - (3 × 4) = 33
```

**One Medium and four Informational findings:**

```text
95 - 15 - (4 × 0) = 80
```

**Two Critical findings:**

```text
max(0, 95 - (2 × 60)) = 0
```

**Availability did not pass:**

```text
score = null
```

## Grade and CLI status

There are no letter grades or score bands in the implementation. The CLI
prints a passing score as `N/95`, or `Unrated` when the score is `null`.
The process exit code is based on target availability, assessment completion,
argument/policy validity, and whether the report was written; it is not
selected from a score threshold. In particular, a reachable server returning
an HTTP error can have a saved, unrated report and still produce exit code 1
because the assessment is incomplete.

## Coverage field

`coverage` is a separate report field and does not change the score. It is
computed from the main response and the HTML sample:

- `100` when the scanner's HTML-head availability condition is met.
- `50` when the main response is successful (2xx), but that condition is not
  met.
- `0` when the main response is not successful or did not complete.

The HTML-head condition means a successful main request yielded an HTML sample
and, if the sample was truncated, that sample contains `</head>`. The separate
`complete` boolean is true only when this condition is met and the HTML sample
was not truncated. These values describe this tool's bounded coverage; they
are not percentages of all possible security controls.

## Source of truth

The deduction table and gate are implemented in `webcheck/models.py` as
`_DEDUCTION`, `SCORE_MAX`, and `score()`. Finding severities are assigned by
the check modules. Tests cover the score result, ordering independence, and
the unrated case when Availability does not pass.
